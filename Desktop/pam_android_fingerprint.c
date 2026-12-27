/* Offer phone approval and the PC password at the same time.
 *
 * pam_exec blocks the stack, so a typed password is not read until the phone
 * request ends. This module runs the same phone helper while the application's
 * password conversation is already open, and uses whichever finishes first:
 *
 *   phone approved     PAM_SUCCESS   skip the password modules
 *   password entered   PAM_IGNORE    stored as PAM_AUTHTOK for pam_unix
 *   dialog cancelled   PAM_CONV_ERR
 *
 * It never checks the password itself, and a failed or offline phone only
 * leaves the password prompt open. Module arguments are the helper command.
 *
 * The conversation runs in a forked copy of the application, which can be
 * killed while blocked in a read without leaving locks behind. That suits
 * polkit-agent-helper-1: a single-threaded process with a line-based agent
 * pipe. It does NOT suit sudo or login (killing a terminal prompt would leave
 * echo disabled) or multi-threaded/graphical PAM applications.
 *
 * Build: cc -O2 -fPIC -shared -Wall -Wextra -Werror \
 *           Desktop/pam_android_fingerprint.c \
 *           -o build/pam_android_fingerprint.so -lpam
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/pidfd.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

/* One status byte plus the password: below PIPE_BUF, so writes are atomic. */
#define ANSWER_SIZE (1 + PAM_MAX_RESP_SIZE)
/* Longer than the helper's own bounded ADB cancellation (1 s + 2 s). */
#define WITHDRAW_MS 4000

struct child {
    pid_t pid;
    int fd; /* Phone: pidfd. Prompt: read end of the answer pipe. */
};

/* Returns nonzero only when the child exited normally with status 0. */
static int reap(struct child *child)
{
    int status = 0;
    pid_t result;

    do
        result = waitpid(child->pid, &status, 0);
    while (result < 0 && errno == EINTR);
    close(child->fd);
    int succeeded = result == child->pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    child->pid = child->fd = -1;
    return succeeded;
}

static void stop_prompt(struct child *prompt)
{
    if (prompt->pid < 0)
        return;
    kill(prompt->pid, SIGKILL);
    reap(prompt);
}

static long long now_ms(void)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec * 1000LL + now.tv_nsec / 1000000;
}

/* SIGTERM lets the helper withdraw the request from the phone. */
static void stop_phone(struct child *phone)
{
    if (phone->pid < 0)
        return;
    struct pollfd exited = {.fd = phone->fd, .events = POLLIN};
    long long left, deadline = now_ms() + WITHDRAW_MS;
    int ready = 0;
    kill(phone->pid, SIGTERM);
    while (ready != 1 && (left = deadline - now_ms()) > 0) {
        ready = poll(&exited, 1, (int)left);
        if (ready < 0 && errno != EINTR)
            break;
    }
    if (ready != 1)
        kill(phone->pid, SIGKILL);
    reap(phone);
}

static char *variable(pam_handle_t *pamh, const char *name, int item)
{
    const void *value = NULL;
    char *entry = NULL;

    if (pam_get_item(pamh, item, &value) != PAM_SUCCESS || value == NULL)
        value = "";
    return asprintf(&entry, "%s=%s", name, (const char *)value) < 0 ? NULL : entry;
}

__attribute__((noreturn))
static void exec_phone(pam_handle_t *pamh, pid_t parent, int alive, char **command)
{
    char *environment[] = {
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "PAM_TYPE=auth",
        variable(pamh, "PAM_USER", PAM_USER), variable(pamh, "PAM_SERVICE", PAM_SERVICE),
        variable(pamh, "PAM_RHOST", PAM_RHOST), variable(pamh, "PAM_RUSER", PAM_RUSER),
        variable(pamh, "PAM_TTY", PAM_TTY), NULL};
    for (int i = 0; i < 7; i++)
        if (environment[i] == NULL)
            _exit(127);

    /* stdout is a pipe held by the PAM caller: the helper watches it to notice
     * a caller that died. Nothing is ever read from it. */
    int null = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null < 0 || dup2(alive, STDOUT_FILENO) < 0 || dup2(null, STDIN_FILENO) < 0 ||
        dup2(null, STDERR_FILENO) < 0 || close_range(3, ~0U, 0) < 0)
        _exit(127);

    sigset_t none;
    sigemptyset(&none);
    signal(SIGTERM, SIG_DFL);
    sigprocmask(SIG_SETMASK, &none, NULL);
    /* Like pam_exec seteuid. Changing credentials clears the death signal. */
    if (setreuid(geteuid(), geteuid()) < 0 || prctl(PR_SET_PDEATHSIG, SIGTERM) < 0 ||
        getppid() != parent)
        _exit(127);
    execve(command[0], command, environment);
    _exit(127);
}

static int start_phone(pam_handle_t *pamh, struct child *phone, int *alive, char **command)
{
    int channel[2];
    pid_t parent = getpid();

    if (pipe2(channel, O_CLOEXEC) < 0)
        return -1;
    pid_t pid = fork();
    if (pid == 0)
        exec_phone(pamh, parent, channel[1], command);
    close(channel[1]);
    if (pid < 0) {
        close(channel[0]);
        return -1;
    }
    int descriptor = pidfd_open(pid, 0);
    if (descriptor < 0) {
        kill(pid, SIGKILL);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
            ;
        close(channel[0]);
        return -1;
    }
    *phone = (struct child){pid, descriptor};
    *alive = channel[0];
    return 0;
}

__attribute__((noreturn))
static void run_prompt(pam_handle_t *pamh, pid_t parent, int output)
{
    char answer[ANSWER_SIZE] = {0};
    char *response = NULL;

    if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != parent)
        _exit(1);
    if (pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &response, "%s", "Password: ") != PAM_SUCCESS ||
        response == NULL)
        _exit(1);
    size_t length = strlen(response);
    if (length >= PAM_MAX_RESP_SIZE)
        _exit(1);
    answer[0] = 1;
    memcpy(answer + 1, response, length);
    explicit_bzero(response, length);
    ssize_t written = write(output, answer, length + 1);
    explicit_bzero(answer, sizeof answer);
    /* Never run the application's exit handlers or flush its stdio copies. */
    _exit(written == (ssize_t)(length + 1) ? 0 : 1);
}

static int start_prompt(pam_handle_t *pamh, struct child *prompt)
{
    int channel[2];
    pid_t parent = getpid();

    if (pipe2(channel, O_CLOEXEC) < 0)
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        close(channel[0]);
        run_prompt(pamh, parent, channel[1]);
    }
    close(channel[1]);
    if (pid < 0) {
        close(channel[0]);
        return -1;
    }
    *prompt = (struct child){pid, channel[0]};
    return 0;
}

static int take_password(pam_handle_t *pamh, struct child *prompt)
{
    char answer[ANSWER_SIZE + 1] = {0};
    ssize_t length;
    int result = PAM_CONV_ERR;

    do
        length = read(prompt->fd, answer, ANSWER_SIZE);
    while (length < 0 && errno == EINTR);
    /* No status byte: the conversation failed or the dialog was closed. */
    if (length > 0 && answer[0] == 1)
        result = pam_set_item(pamh, PAM_AUTHTOK, answer + 1) == PAM_SUCCESS
                     ? PAM_IGNORE : PAM_BUF_ERR;
    explicit_bzero(answer, sizeof answer);
    return result;
}

int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    struct child phone = {-1, -1}, prompt = {-1, -1};
    const char *user = NULL;
    int alive = -1;

    (void)flags;
    if (argc < 1 || argv[0][0] != '/') {
        pam_syslog(pamh, LOG_ERR, "an absolute helper command is required");
        return PAM_IGNORE;
    }
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS)
        return PAM_IGNORE;
    char **command = calloc((size_t)argc + 1, sizeof *command);
    if (command == NULL)
        return PAM_IGNORE;
    for (int i = 0; i < argc; i++)
        command[i] = (char *)argv[i];

    /* On any setup failure, pam_unix still asks for the password itself. */
    int result = PAM_IGNORE;
    if (start_phone(pamh, &phone, &alive, command) < 0) {
        pam_syslog(pamh, LOG_WARNING, "cannot start the phone helper: %m");
        goto out;
    }
    if (start_prompt(pamh, &prompt) < 0) {
        pam_syslog(pamh, LOG_WARNING, "cannot start the password prompt: %m");
        goto out;
    }
    for (;;) {
        /* poll() ignores the phone's descriptor once it is -1. */
        struct pollfd ready[] = {{.fd = phone.fd, .events = POLLIN},
                                 {.fd = prompt.fd, .events = POLLIN}};
        if (poll(ready, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            result = PAM_SYSTEM_ERR;
            break;
        }
        /* The dialog goes first: closing it wins over simultaneous approval. */
        if (ready[1].revents) {
            result = take_password(pamh, &prompt);
            break;
        }
        if (ready[0].revents && reap(&phone)) {
            result = PAM_SUCCESS;
            break;
        }
    }
out:
    stop_prompt(&prompt);
    stop_phone(&phone);
    if (alive >= 0)
        close(alive);
    free(command);
    return result;
}

int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_IGNORE;
}
