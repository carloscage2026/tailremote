#include "BuildConfig.h"

#ifndef TAILREMOTE_UPDATE_URL
#define TAILREMOTE_UPDATE_URL ""
#endif

const char *tr_update_manifest_url(void) {
    return TAILREMOTE_UPDATE_URL;
}
