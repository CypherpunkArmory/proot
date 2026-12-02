/*
 * kill_report extension: records tracees that were killed from outside the guest.
 *
 * Android's phantom process killer reaps an app's child processes once there are more of them
 * than it allows, and a PRoot session is nothing but child processes.  What the user sees is
 * parts of their desktop disappearing one at a time, and eventually the session dying, with no
 * error anywhere: SIGKILL cannot be caught, so nothing in the guest gets a chance to complain.
 *
 * Nothing outside the guest can see it either.  Measured on a Pixel 8, a session that lost 30
 * processes this way produced no ActivityManager kill record, no cgroup OOM, no lmkd entry and
 * no ApplicationExitInfo -- the app process itself survived, so as far as Android was concerned
 * nothing happened.  PRoot is the only vantage point that sees these deaths, because it is the
 * tracer: every tracee's exit comes back to it through waitpid(2) with the signal that caused
 * it.
 *
 * So this writes them down, for the app to find afterwards and offer the user the fix.
 *
 * Two things make a record trustworthy:
 *
 *   - A SIGKILL raised *inside* the guest looks identical from the outside, and guests kill
 *     their own processes all the time.  PRoot sees the kill(2), tkill(2), tgkill(2) and
 *     rt_[tg]sigqueueinfo(2) that tracees make, so a SIGKILL with no matching syscall is one
 *     the guest did not ask for.  Only the tracer can draw that distinction.  A match is made
 *     by process, not thread (a SIGKILL to any thread ends them all, and each thread's death
 *     arrives separately, so a process's death is recorded once, by its first thread), and a
 *     kill(2) of a process group, or of everything, matches every process in it.  A process
 *     that asked, with prctl(PR_SET_PDEATHSIG), to be killed when its parent ends (as
 *     bwrap --die-with-parent does) is recorded as killed by its "parent": the guest's own
 *     doing too.  Were its parent killed from outside, that death is the external one.
 *
 *   - PRoot is itself a candidate for the same treatment, and is among the oldest processes in
 *     the session, which is the order the killer works in.  Every record is therefore flushed
 *     to disk as it happens rather than at exit, and a clean shutdown is marked explicitly: a
 *     report that starts and never finishes says the session was killed even when PRoot did not
 *     survive to say so.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "cli/note.h"
#include "extension/extension.h"
#include "syscall/seccomp.h"
#include "syscall/sysnum.h"
#include "tracee/reg.h"
#include "tracee/tracee.h"

/* What this extension knows of each tracee.  */
typedef struct {
	/* The process it is part of: 0 for its own, or for a thread, its first thread's pid.  */
	pid_t tgid;

	/* It asked, with prctl(PR_SET_PDEATHSIG, SIGKILL), to be killed when its parent ends.  */
	bool dies_with_parent;
} Config;

/*
 * Process-wide rather than per-extension state.
 *
 * The extension is inherited by every tracee, so per-tracee copies would mean one report file
 * per process in the session.  There is one PRoot process and one report, so the file and the
 * record of recent kills belong to the process.
 */
static int report_fd = -1;

/* Kills the guest asked for, waiting to be matched against the deaths they cause.  A kill of a
 * process group takes one for each process in it.  */
#define MAX_PENDING_KILLS 256

typedef struct {
	pid_t target;
	int signal;
} GuestKill;

static GuestKill pending_kills[MAX_PENDING_KILLS];
static size_t next_pending_kill;

static void append(const char *line, size_t length)
{
	if (report_fd < 0)
		return;

	/* A failed or short write loses one record.  There is nothing useful to do about it
	 * here -- complaining would land in the guest's own output -- and a truncated line is
	 * discarded by whoever reads the report.  */
	if (write(report_fd, line, length) != (ssize_t) length)
		return;

	/* Flushed as it happens: PRoot may be the next thing killed, and anything still sitting
	 * in a buffer would go with it.  */
	(void) fsync(report_fd);
}

static void record_clean_exit(void)
{
	char line[64];
	int length;

	if (report_fd < 0)
		return;

	length = snprintf(line, sizeof(line), "clean pid=%d unix=%lld\n",
			(int) getpid(), (long long) time(NULL));
	if (length > 0)
		append(line, (size_t) length);

	(void) close(report_fd);
	report_fd = -1;
}

/**
 * Opens @path for the report, once per PRoot process.
 */
static int open_report(Tracee *tracee, const char *path)
{
	char line[64];
	int length;

	if (report_fd >= 0)
		return 0;

	if (path == NULL || path[0] == '\0') {
		note(tracee, WARNING, USER, "kill-report: no path given");
		return -1;
	}

	report_fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
	if (report_fd < 0) {
		note(tracee, WARNING, SYSTEM, "kill-report: can't open '%s'", path);
		return -1;
	}

	length = snprintf(line, sizeof(line), "start pid=%d unix=%lld\n",
			(int) getpid(), (long long) time(NULL));
	if (length > 0)
		append(line, (size_t) length);

	/* Runs on every ordinary exit and on none of the deaths this extension is about, which
	 * is exactly the distinction the report needs to record.  */
	(void) atexit(record_clean_exit);

	return 0;
}

/**
 * Remembers that a tracee asked to send @signal to @target.
 */
static void remember_guest_kill(pid_t target, int signal)
{
	pending_kills[next_pending_kill].target = target;
	pending_kills[next_pending_kill].signal = signal;
	next_pending_kill = (next_pending_kill + 1) % MAX_PENDING_KILLS;
}

/**
 * Whether the guest asked for @pid to be killed; forgets the request if so.
 *
 * Consumed on the first match so that one kill(2) cannot excuse two deaths.
 */
static bool guest_asked_for(pid_t pid, int signal)
{
	size_t i;

	for (i = 0; i < MAX_PENDING_KILLS; i++) {
		if (pending_kills[i].target != pid || pending_kills[i].signal != signal)
			continue;

		pending_kills[i].target = 0;
		pending_kills[i].signal = 0;
		return true;
	}

	return false;
}

/**
 * The process @pid is part of: @pid itself, or for a thread, its process's first thread.
 */
static pid_t process_of(pid_t pid)
{
	char path[64];
	char line[128];
	FILE *status;
	int tgid = (int) pid;

	(void) snprintf(path, sizeof(path), "/proc/%d/status", (int) pid);
	status = fopen(path, "re");
	if (status == NULL)
		return pid;

	while (fgets(line, sizeof(line), status) != NULL) {
		if (sscanf(line, "Tgid: %d", &tgid) == 1)
			break;
	}
	(void) fclose(status);

	return (pid_t) tgid;
}

/**
 * Remembers a kill of every tracee in the process group @pgid, or of every tracee when @pgid
 * is 0 (kill(-1, ...)).  They are listed now, while they are alive to say which group they are
 * in; by the time their deaths arrive they can't.  /proc lists processes, not threads.
 */
static void remember_group_kill(const Tracee *tracee, pid_t pgid, int signal)
{
	struct dirent *entry;
	DIR *proc;
	pid_t pid;

	proc = opendir("/proc");
	if (proc == NULL)
		return;

	while ((entry = readdir(proc)) != NULL) {
		pid = (pid_t) atoi(entry->d_name);
		if (pid <= 0 || get_tracee(tracee, pid, false) == NULL)
			continue;
		if (pgid != 0 && getpgid(pid) != pgid)
			continue;
		remember_guest_kill(pid, signal);
	}
	(void) closedir(proc);
}

/**
 * The config of the first thread of @tracee's process, which records the process's death.
 */
static Config *process_config(Tracee *tracee, Config *config)
{
	Extension *extension;
	Tracee *first;

	if (config->tgid == 0 || config->tgid == tracee->pid)
		return config;

	first = get_tracee(tracee, config->tgid, false);
	if (first == NULL)
		return config;

	extension = get_extension(first, kill_report_callback);
	return extension != NULL && extension->config != NULL ? extension->config : config;
}

/**
 * Notes a kill(2), tkill(2), tgkill(2), rt_sigqueueinfo(2) or rt_tgsigqueueinfo(2) as the
 * tracee makes it, and a prctl(PR_SET_PDEATHSIG).
 *
 * The signal has not been delivered yet, so this only records the intent; whether anything
 * died of it is settled later, when the death arrives.
 */
static void handle_kill_syscall(Tracee *tracee, Config *config)
{
	word_t sysnum = get_sysnum(tracee, ORIGINAL);
	pid_t target;
	int signal;

	switch (sysnum) {
	case PR_kill:
	case PR_tkill:
	case PR_rt_sigqueueinfo:
		target = (pid_t) peek_reg(tracee, CURRENT, SYSARG_1);
		signal = (int) peek_reg(tracee, CURRENT, SYSARG_2);
		break;

	case PR_tgkill:
	case PR_rt_tgsigqueueinfo:
		/* (tgid, tid, sig): the thread is what was named.  */
		target = (pid_t) peek_reg(tracee, CURRENT, SYSARG_2);
		signal = (int) peek_reg(tracee, CURRENT, SYSARG_3);
		break;

	case PR_prctl:
		if (peek_reg(tracee, CURRENT, SYSARG_1) == PR_SET_PDEATHSIG)
			process_config(tracee, config)->dies_with_parent =
				(peek_reg(tracee, CURRENT, SYSARG_2) == SIGKILL);
		return;

	default:
		return;
	}

	/* Only SIGKILL's deaths are recorded (see handle_death), and a group SIGTERM or SIGHUP
	 * from the shell is common enough that listing the group's processes for it would be
	 * work for nothing.  */
	if (signal != SIGKILL)
		return;

	if (sysnum != PR_kill || target > 0)
		remember_guest_kill(process_of(target), signal);
	else if (target == 0)
		remember_group_kill(tracee, getpgid(tracee->pid), signal);
	else if (target == -1)
		remember_group_kill(tracee, 0, signal);
	else
		remember_group_kill(tracee, -target, signal);
}

/**
 * Writes down a tracee that was killed.
 *
 * Only signals that cannot be caught are worth recording.  A tracee that dies of SIGTERM or
 * SIGHUP had the chance to refuse, so something in the guest was talking to it; SIGKILL is the
 * one that arrives without discussion.
 */
static void handle_death(Tracee *tracee, const Config *config, int wait_status)
{
	const char *origin;
	char line[160];
	int length;
	int signal;

	if (!WIFSIGNALED(wait_status))
		return;

	signal = WTERMSIG(wait_status);
	if (signal != SIGKILL)
		return;

	/* A thread's process dies with it; that death is recorded once, by the first thread.  */
	if (config->tgid != 0 && config->tgid != tracee->pid)
		return;

	if (guest_asked_for(tracee->pid, signal))
		origin = "guest";
	else if (config->dies_with_parent)
		origin = "parent";
	else
		origin = "external";

	length = snprintf(line, sizeof(line),
			"kill vpid=%llu pid=%d signal=%d origin=%s unix=%lld\n",
			(unsigned long long) tracee->vpid, (int) tracee->pid, signal,
			origin, (long long) time(NULL));
	if (length > 0)
		append(line, (size_t) length);
}

/**
 * Handler for this @extension.  See ExtensionEvent for the meaning of @data1 and @data2.
 */
int kill_report_callback(Extension *extension, ExtensionEvent event,
			intptr_t data1, intptr_t data2)
{
	switch (event) {
	case INITIALIZATION: {
		static FilteredSysnum filtered_sysnums[] = {
			{ PR_kill,              0 },
			{ PR_tkill,             0 },
			{ PR_tgkill,            0 },
			{ PR_rt_sigqueueinfo,   0 },
			{ PR_rt_tgsigqueueinfo, 0 },
			{ PR_prctl,             0 },
			FILTERED_SYSNUM_END,
		};
		extension->filtered_sysnums = filtered_sysnums;
		extension->config = talloc_zero(extension, Config);
		if (extension->config == NULL)
			return -1;
		return open_report(TRACEE(extension), (const char *) data1);
	}

	/* Every tracee needs it: the deaths worth recording are of processes deep in the
	 * session, not of the one PRoot started with.  Each with its own config.  */
	case INHERIT_PARENT:
		return 1;

	case INHERIT_CHILD: {
		const Config *parent = ((Extension *) data1)->config;
		Tracee *creator = TRACEE((Extension *) data1);
		Config *config;

		config = talloc_zero(extension, Config);
		if (config == NULL)
			return -1;
		extension->config = config;

		/* The same tracee, reconfigured: nothing about it has changed.  */
		if ((word_t) data2 == CLONE_RECONF) {
			*config = *parent;
			return 0;
		}

		/* A new process starts afresh: the kernel clears PR_SET_PDEATHSIG for every new
		 * task.  A thread is part of its creator's process.  */
		if (((word_t) data2 & CLONE_THREAD) != 0)
			config->tgid = parent->tgid != 0 ? parent->tgid : creator->pid;
		return 0;
	}

	case SYSCALL_ENTER_END:
		handle_kill_syscall(TRACEE(extension), extension->config);
		return 0;

	case NEW_STATUS:
		handle_death(TRACEE(extension), extension->config, (int) data1);
		return 0;

	default:
		return 0;
	}
}
