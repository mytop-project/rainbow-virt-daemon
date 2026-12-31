#include "rvd_events.h"

#include <poll.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void check(int ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "failed: %s\n", what);
        failures++;
    }
}

static rvd_event lifecycle(const char *name, const char *state)
{
    rvd_event e;
    memset(&e, 0, sizeof e);
    e.kind = RVD_EV_DOMAIN_LIFECYCLE;
    snprintf(e.connection, sizeof e.connection, "test:///default");
    snprintf(e.uuid, sizeof e.uuid, "6695eb01-f6a4-8304-79aa-97f2502e193f");
    snprintf(e.name, sizeof e.name, "%s", name);
    snprintf(e.state, sizeof e.state, "%s", state);
    return e;
}

int main(void)
{
    int fd = rvd_events_init();
    check(fd >= 0 && rvd_events_init() == fd, "the wake-up pipe is made once");
    check(rvd_events_latest() == 0, "an empty journal");

    rvd_event first = lifecycle("vm \"one\"", "started");
    rvd_events_publish(&first);
    struct pollfd wake = {fd, POLLIN, 0};
    check(poll(&wake, 1, 0) == 1, "publishing wakes the reader");
    rvd_events_clear_signal();
    check(poll(&wake, 1, 0) == 0, "clearing empties the pipe");

    rvd_event out[8];
    int reset = 1;
    check(rvd_events_since(0, out, 8, &reset) == 1 && reset == 0 && out[0].seq == 1, "the first event is numbered 1");
    check(rvd_events_since(1, out, 8, &reset) == 0, "nothing after the newest");

    char json[1024];
    int n = rvd_event_json(&out[0], 0, json, sizeof json);
    check(n > 0 && strstr(json, "\"name\":\"vm \\\"one\\\"\"") != NULL, "names are escaped");
    check(strstr(json, "\"event\":\"domain-lifecycle\"") != NULL && strstr(json, "\"state\":\"started\"") != NULL,
          "lifecycle events carry their state");

    rvd_event device = lifecycle("vm", "");
    device.kind = RVD_EV_DEVICE_ADDED;
    snprintf(device.device, sizeof device.device, "usb0");
    check(rvd_event_json(&device, 0, json, sizeof json) == 0, "device events are only for trusted callers");
    check(rvd_event_json(&device, 1, json, sizeof json) > 0 && strstr(json, "\"device\":\"usb0\"") != NULL,
          "trusted callers see the device alias");
    check(rvd_event_json(&out[0], 0, json, 16) == -1, "a reply that does not fit is refused");

    /* A subscriber further behind than the ring holds gets a reset and resumes from the oldest event kept. */
    for (int i = 0; i < RVD_EVENT_RING + 10; i++) {
        rvd_event e = lifecycle("vm", "resumed");
        rvd_events_publish(&e);
    }
    size_t got = rvd_events_since(1, out, 8, &reset);
    check(reset == 1 && got == 8 && out[0].seq == rvd_events_latest() - RVD_EVENT_RING + 1, "a stale cursor resets");
    got = rvd_events_since(rvd_events_latest() - 2, out, 8, &reset);
    check(reset == 0 && got == 2, "a recent cursor reads what follows it");

    char escaped[8];
    check(rvd_json_escape("a\nb", escaped, sizeof escaped) == -1, "a buffer too short is refused");
    char wide[32];
    check(rvd_json_escape("a\nb", wide, sizeof wide) == 8 && strcmp(wide, "a\\u000ab") == 0, "control characters escape");
    return failures == 0 ? 0 : 1;
}
