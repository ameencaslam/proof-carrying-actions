/*
 * Proof-Carrying Actions C API.
 *
 * Load libpca (pca.dll on Windows), create one PcaPolicy handle with
 * pca_policy_new, and call pca_policy_decide for each action. All functions
 * are thread-safe. Error messages are stored per thread.
 *
 * Status code 0 means success; 1 means an error. On error, call
 * pca_last_error() on the same thread for a message.
 */
#ifndef PCA_H
#define PCA_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef _WIN32
#define PCA_API __declspec(dllimport)
#else
#define PCA_API
#endif

typedef struct PcaPolicy PcaPolicy;

/* Library version, for example "1.2.0". Do not free. */
PCA_API const char *pca_version(void);

/* Last error on this thread. Valid until the next PCA call on this thread.
 * Returns an empty string when no error is set. Do not free. */
PCA_API const char *pca_last_error(void);

/* Validate policy_json and write a reusable handle to *out_policy.
 * Returns 0 on success, 1 on error. Free the handle with pca_policy_free. */
PCA_API int32_t pca_policy_new(const char *policy_json, PcaPolicy **out_policy);

/* Validate action_json and optional context_json (may be NULL), then write a
 * newly allocated compact decision JSON string to *out_decision_json.
 * Returns 0 on success, 1 on error. Free the string with pca_string_free. */
PCA_API int32_t pca_policy_decide(const PcaPolicy *policy,
                                  const char *action_json,
                                  const char *context_json,
                                  char **out_decision_json);

/* Free a handle returned by pca_policy_new. NULL is ignored. */
PCA_API void pca_policy_free(PcaPolicy *policy);

/* Free a string returned by pca_policy_decide. NULL is ignored. */
PCA_API void pca_string_free(char *text);

#ifdef __cplusplus
}
#endif

#endif /* PCA_H */
