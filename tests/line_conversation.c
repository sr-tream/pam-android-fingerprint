/* Test-only PAM application: a line-based stdio conversation on stdin/stdout,
 * the same shape as a Polkit agent helper. Authenticates in a private confdir.
 * Usage: line_conversation SERVICE USER ABSOLUTE_CONFDIR */
#define _GNU_SOURCE
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int converse(int count, const struct pam_message **messages,
                    struct pam_response **responses, void *data)
{
    char line[PAM_MAX_RESP_SIZE];

    (void)data;
    if (count != 1)
        return PAM_CONV_ERR;
    printf("PROMPT %s\n", messages[0]->msg);
    fflush(stdout);
    struct pam_response *reply = calloc(1, sizeof *reply);
    if (reply == NULL || fgets(line, sizeof line, stdin) == NULL) {
        free(reply);
        return PAM_CONV_ERR;
    }
    line[strcspn(line, "\n")] = '\0';
    reply->resp = strdup(line);
    *responses = reply;
    return PAM_SUCCESS;
}

int main(int argc, char **argv)
{
    struct pam_conv conversation = {converse, NULL};
    pam_handle_t *handle = NULL;
    char cookie[64];

    /* Buffered input before PAM starts, like the agent's cookie line. */
    if (argc != 4 || fgets(cookie, sizeof cookie, stdin) == NULL ||
        pam_start_confdir(argv[1], argv[2], &conversation, argv[3], &handle) != PAM_SUCCESS)
        return 2;
    int status = pam_authenticate(handle, 0);
    pam_end(handle, status);
    puts(status == PAM_SUCCESS ? "SUCCESS" : "FAILURE");
    return status == PAM_SUCCESS ? 0 : 1;
}
