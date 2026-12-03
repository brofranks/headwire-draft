#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "headwire_android.h"

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    char text[4096] = {0};
    FILE *f = fopen(argv[1], "r");
    if (!f || !fread(text, 1, sizeof(text)-1, f)) return 2;
    fclose(f);
    int32_t h = 0;
    char *settings = NULL;
    char *error = HeadwirePrepareConfig(text, &h, &settings);
    if (strcmp(argv[2], "ok")) {
        if (!error || !strstr(error, argv[2])) {
            fprintf(stderr, "unexpected status: %s\n", error ? error : "accepted");
            return 1;
        }
        HeadwireFree(error);
    } else {
        if (error || !h || !settings || !strstr(settings, "100.64.0.1")) {
            fprintf(stderr, "preparation failed: %s\n", error ? error : "settings");
            return 1;
        }
        HeadwireFree(settings);
        error = HeadwireNetworkChanged(h, "wlan0",
            "[{\"name\":\"wlan0\",\"index\":3,\"mtu\":1500,\"up\":true,\"addresses\":[\"fe80::1%wlan0/64\"]}]");
        if (error) { fprintf(stderr, "%s\n", error); return 1; }
        HeadwireStop(h);
    }
    printf("PASS %s\n", argv[1]);
}
