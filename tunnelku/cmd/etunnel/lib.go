//go:build android

// Package main builds libetunnel.so for Android: a tiny cgo/JNI wrapper
// around tunnelku/internal/engine. Java class com.tunnelku.TunnelNative
// declares the native methods; exported symbols use JNI naming. The Go
// engine's outbound sockets are protected from the VPN via a JNI callback
// into TunnelNative.protectFd.
package main

/*
#include <stdlib.h>
#include <jni.h>

static JavaVM* g_vm = NULL;

static void tk_store_vm(JNIEnv* env) {
	if (g_vm == NULL) {
		(*env)->GetJavaVM(env, &g_vm);
	}
}

static int tk_protect(int fd) {
	if (g_vm == NULL) return 0;
	JNIEnv* env = NULL;
	jint st = (*g_vm)->GetEnv(g_vm, (void**)&env, JNI_VERSION_1_6);
	if (st == JNI_EDETACHED) {
		if ((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) != JNI_OK) return 0;
	} else if (st != JNI_OK) {
		return 0;
	}
	jclass cls = (*env)->FindClass(env, "com/tunnelku/TunnelNative");
	if (cls == NULL) return 0;
	jmethodID mid = (*env)->GetStaticMethodID(env, cls, "protectFd", "(I)Z");
	if (mid == NULL) return 0;
	return (int)(*env)->CallStaticBooleanMethod(env, cls, mid, (jint)fd);
}
*/
import "C"

import (
	"sync"

	"tunnelku/internal/engine"
	"tunnelku/internal/qtype"
)

var (
	mu  sync.Mutex
	eng *engine.Engine
)

// TkProtect is called from the engine (any goroutine) to exempt an fd
// from the VPN. It always succeeds on non-Android builds by not existing.
func tkProtect(fd uintptr) bool {
	return C.tk_protect(C.int(fd)) != 0
}

//export Java_com_tunnelku_TunnelNative_TunnelStart
func Java_com_tunnelku_TunnelNative_TunnelStart(env *C.JNIEnv, class C.jclass, resolver, domain, password, socksAddr, qtypesCsv *C.char, pollMs, inflight, sockets C.int) C.int {
	C.tk_store_vm(env)
	mu.Lock()
	defer mu.Unlock()
	if eng != nil {
		eng.Close()
		eng = nil
	}
	e, err := engine.Start(engine.Config{
		Resolver:  C.GoString(resolver),
		Domain:    C.GoString(domain),
		Password:  C.GoString(password),
		SocksAddr: C.GoString(socksAddr),
		PollMs:    int(pollMs),
		Inflight:  int(inflight),
		Sockets:   int(sockets),
		Protect:   tkProtect,
		QTypes:    qtype.ParseQTypes(C.GoString(qtypesCsv)),
	})
	if err != nil {
		return -1
	}
	eng = e
	return 0
}

//export Java_com_tunnelku_TunnelNative_TunnelStop
func Java_com_tunnelku_TunnelNative_TunnelStop(env *C.JNIEnv, class C.jclass) {
	mu.Lock()
	defer mu.Unlock()
	if eng != nil {
		eng.Close()
		eng = nil
	}
}

//export Java_com_tunnelku_TunnelNative_TunnelReady
func Java_com_tunnelku_TunnelNative_TunnelReady(env *C.JNIEnv, class C.jclass) C.int {
	mu.Lock()
	defer mu.Unlock()
	if eng != nil && eng.Ready() {
		return 1
	}
	return 0
}

func main() {}
