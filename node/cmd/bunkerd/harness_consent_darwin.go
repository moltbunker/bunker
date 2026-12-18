//go:build darwin && arm64 && cgo && builder_vm

package main

/*
#cgo LDFLAGS: -framework CoreFoundation
#include <CoreFoundation/CoreFoundation.h>
#include <stdlib.h>

// No shell, browser or model-controlled formatting. A missing Aqua session,
// a timeout and the default action all deny the request.
static int harnessConsentDialog(const char *text) {
    CFStringRef message=CFStringCreateWithCString(NULL,text,kCFStringEncodingUTF8);
    if (!message) return 0;
    CFOptionFlags answer=kCFUserNotificationCancelResponse;
    SInt32 status=CFUserNotificationDisplayAlert(90,kCFUserNotificationCautionAlertLevel,
        NULL,NULL,NULL,CFSTR("Bunker • Local agent request"),message,
        CFSTR("Cancel"),CFSTR("Approve"),NULL,&answer);
    CFRelease(message);
    return status==0 && answer==kCFUserNotificationAlternateResponse;
}
*/
import "C"

import (
	"context"
	"sync"
	"unsafe"
)

var harnessPrompt sync.Mutex

func harnessConsent(ctx context.Context, _ string, detail string) bool {
	if ctx.Err() != nil || !harnessPrompt.TryLock() {
		return false
	}
	defer harnessPrompt.Unlock()
	msg := C.CString(detail)
	defer C.free(unsafe.Pointer(msg))
	return C.harnessConsentDialog(msg) == 1 && ctx.Err() == nil
}
