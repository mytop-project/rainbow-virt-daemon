#ifndef RVD_JOBS_H
#define RVD_JOBS_H

#include <stddef.h>
#include <stdint.h>

/* Jobs (tracker #1037, job J3): anything that takes longer than a moment (create, clone, snapshot, update, backup, pull)
 * runs as a job the daemon owns, so it outlives the program that asked for it. Each change is published to the event
 * journal as a `job` event. Jobs live in memory: a daemon restart ends the record of finished jobs, and a job that was
 * running is reported to the person by whoever restarts it (the provider's own state is the truth). */

#define RVD_JOBS_MAX 64

typedef enum { RVD_JOB_RUNNING = 0, RVD_JOB_SUCCEEDED, RVD_JOB_FAILED, RVD_JOB_CANCELLED } rvd_job_state;

/* Asked from the socket loop when the person cancels; runs on the caller's thread and must only signal the work. */
typedef void (*rvd_job_cancel_fn)(uint64_t id, void *context);

/* Starts a job. `title` is what the person sees ("Create Work"), `target` the environment or object id it acts on.
 * `cancel` is NULL when the job cannot be stopped safely. Returns the job id (from 1), or 0 when the table is full of
 * running jobs. Finished jobs are forgotten oldest first to make room. */
uint64_t rvd_job_start(const char *title, const char *target, rvd_job_cancel_fn cancel, void *context);

/* Reports progress: `percent` 0 to 100, or -1 when it cannot be measured; `step` says in words what happens now. */
void rvd_job_progress(uint64_t id, int percent, const char *step);

/* Ends a job. `result` is a JSON object (or NULL) for success; `reason` plain words for failure or cancellation. */
void rvd_job_finish(uint64_t id, rvd_job_state state, const char *result, const char *reason);

/* Asks a running job to stop. Returns 0 when it was asked, -1 when there is no such running job, -2 when it cannot be
 * cancelled. The job reports its own end. */
int rvd_job_cancel(uint64_t id);

/* {"jobs":[...]} newest first, or one job's object for `id` > 0 (-1 when unknown). Returns the length or -1. */
int rvd_jobs_render(uint64_t id, char *buf, size_t capacity);

/* Forgets every job (tests). */
void rvd_jobs_reset(void);

#endif
