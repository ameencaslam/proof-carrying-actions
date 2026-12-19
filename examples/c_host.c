#include "pca.h"
#include <stdio.h>
#include <stdlib.h>

static char *read_file(const char *path) {
    FILE *file = fopen(path, "rb");
    if (!file) return NULL;
    if (fseek(file, 0, SEEK_END) != 0) { fclose(file); return NULL; }
    long size = ftell(file);
    if (size < 0) { fclose(file); return NULL; }
    rewind(file);
    char *text = malloc((size_t)size + 1);
    if (!text) { fclose(file); return NULL; }
    size_t read = fread(text, 1, (size_t)size, file);
    fclose(file);
    text[read] = '\0';
    return text;
}

int main(void) {
    printf("pca %s\n", pca_version());
    char *policy_json = read_file("examples/policy.json");
    char *action_json = read_file("examples/action_allow.json");
    char *context_json = read_file("examples/context_dev.json");
    if (!policy_json || !action_json || !context_json) {
        fprintf(stderr, "cannot read examples\n");
        free(policy_json); free(action_json); free(context_json);
        return 1;
    }
    PcaPolicy *policy = NULL;
    if (pca_policy_new(policy_json, &policy) != 0) {
        fprintf(stderr, "policy error: %s\n", pca_last_error());
        free(policy_json); free(action_json); free(context_json);
        return 1;
    }
    char *decision = NULL;
    if (pca_policy_decide(policy, action_json, context_json, &decision) != 0) {
        fprintf(stderr, "decide error: %s\n", pca_last_error());
        pca_policy_free(policy);
        free(policy_json); free(action_json); free(context_json);
        return 1;
    }
    printf("%s\n", decision);
    pca_string_free(decision);
    pca_policy_free(policy);
    free(policy_json); free(action_json); free(context_json);
    return 0;
}
