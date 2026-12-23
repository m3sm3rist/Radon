//go:build darwin && cgo

package main

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <bsm/libbsm.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static int check_radon_peer(int fd, uid_t uid, const char *hash) {
    uid_t euid;
    gid_t egid;
    audit_token_t token;
    socklen_t size = sizeof(token);
    if (getpeereid(fd, &euid, &egid) != 0 || euid != uid ||
        getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) != 0 || size != sizeof(token)) {
        return 0;
    }
    // Bind the check to the kernel's peer audit token, not a user-supplied PID or path.
    CFDataRef tokenData = CFDataCreate(NULL, (const UInt8 *)&token, sizeof(token));
    if (!tokenData) return 0;
    const void *key = kSecGuestAttributeAudit;
    const void *value = tokenData;
    CFDictionaryRef attributes = CFDictionaryCreate(NULL, &key, &value, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFRelease(tokenData);
    if (!attributes) return 0;
    SecCodeRef code = NULL;
    OSStatus status = SecCodeCopyGuestWithAttributes(NULL, attributes, kSecCSDefaultFlags, &code);
    CFRelease(attributes);
    if (status != errSecSuccess || !code) return 0;

    char requirement[64];
    snprintf(requirement, sizeof(requirement), "cdhash H\"%s\"", hash);
    CFStringRef text = CFStringCreateWithCString(NULL, requirement, kCFStringEncodingASCII);
    SecRequirementRef expected = NULL;
    status = errSecAllocate;
    if (text) {
        status = SecRequirementCreateWithString(text, kSecCSDefaultFlags, &expected);
        CFRelease(text);
    }
    int valid = status == errSecSuccess && expected &&
        SecCodeCheckValidity(code, kSecCSDefaultFlags, expected) == errSecSuccess;
    if (expected) CFRelease(expected);
    CFRelease(code);
    return valid;
}
*/
import "C"

import "unsafe"

func peerHasHash(fd, uid int, hash string) bool {
	value := C.CString(hash)
	defer C.free(unsafe.Pointer(value))
	return C.check_radon_peer(C.int(fd), C.uid_t(uid), value) == 1
}
