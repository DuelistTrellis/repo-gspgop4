/*
 * meru_host.h — C-ABI for the MeruDevTools platform host (plan §8.1).
 *
 * The GUI / CLI / any embedder talk to the platform through THIS header only
 * (plan R5). Every `*_json` function returns a heap-allocated, NUL-terminated
 * UTF-8 JSON string that the caller MUST release with `meru_free`. The JSON
 * shapes are the serde types in `meru_abi` (plan §8.2).
 *
 * Threading: all functions are safe to call from any thread. Event callbacks are
 * invoked on the publishing thread; keep them short and do not call back into a
 * `*_json` function that could deadlock on your own locks.
 */
#ifndef MERU_HOST_H
#define MERU_HOST_H

#ifdef __cplusplus
extern "C" {
#endif

/* Static version string ("0.5.0"). Do NOT free. */
const char* meru_version(void);

/* HostCaps JSON: os/arch/cpu_vendor/vmx/svm/ept_or_npt/intel_pt/... */
char* meru_caps_json(void);

/* EngineInfo[] JSON: registered engines + capabilities. */
char* meru_engines_json(void);

/* ProviderInfo[] JSON: sandbox providers + availability (for auto-select/GUI). */
char* meru_providers_json(void);

/* Open a case. `cfg` is CaseConfig JSON; returns Case JSON. */
char* meru_open_case_json(const char* cfg);

/* Run a pipeline. `req` is RunRequest JSON; returns RunResult JSON. */
char* meru_run_pipeline_json(const char* req);

/* Live events. `event_json` is an Event JSON string valid only for the call. */
typedef void (*meru_event_cb)(const char* event_json, void* user);

/* Subscribe; returns a subscription id (>0) or -1 on error. */
int meru_subscribe(meru_event_cb cb, void* user);

/* Cancel a subscription previously returned by meru_subscribe. */
void meru_unsubscribe(int sub_id);

/* Free a char* returned by any *_json function. NULL is ignored. */
void meru_free(char* ptr);

#ifdef __cplusplus
}
#endif

#endif /* MERU_HOST_H */
