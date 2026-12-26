//go:build android

// Package main builds libetunnel.so for Android: a tiny cgo/JNI wrapper
// around tunnelku/internal/engine. Java class com.tunnelku.TunnelNative
// declares the native methods; exported symbols use JNI naming. The Go
// engine's outbound sockets are protected from the VPN via a JNI callback
// into TunnelNative.protectFd (global class/method refs captured while the
// calling Java thread's classloader is active).
package main

/*
#include <stdlib.h>
#include <jni.h>

static JavaVM* g_vm = NULL;
static jclass g_cls = NULL;
static jmethodID g_mid = NULL;

static void tk_store_vm(JNIEnv* env) {
	if (g_vm != NULL) return;
	(*env)->GetJavaVM(env, &g_vm);
	jclass cls = (*env)->FindClass(env, "com/tunnelku/TunnelNative");
	if (cls != NULL) {
		g_cls = (*env)->NewGlobalRef(env, cls);
		g_mid = (*env)->GetStaticMethodID(env, g_cls, "protectFd", "(I)Z");
		(*env)->DeleteLocalRef(env, cls);
	}
	if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
}

static int tk_protect(int fd) {
	if (g_vm == NULL || g_cls == NULL || g_mid == NULL) return 0;
	JNIEnv* env = NULL;
	jint st = (*g_vm)->GetEnv(g_vm, (void**)&env, JNI_VERSION_1_6);
	if (st == JNI_EDETACHED) {
		// Never attach Go runtime threads (can deadlock/crash with ART).
		// Socket protection happens on Java-created threads at engine
		// start; detached goroutines simply skip (TCP-fallback query
		// then fails cleanly and the packet is resent over UDP).
		return 0;
	} else if (st != JNI_OK) {
		return 0;
	}
	jboolean r = (*env)->CallStaticBooleanMethod(env, g_cls, g_mid, (jint)fd);
	if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
	return (int)r;
}

static jstring tk_new_string(JNIEnv* env, const char* s) {
	return (*env)->NewStringUTF(env, s);
}
*/
import "C"

import (
	"sync"
	"unsafe"

	"tunnelku/internal/engine"
	"tunnelku/internal/qtype"
)

var (
	mu      sync.Mutex
	eng     *engine.Engine
	lastErr string
)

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
		lastErr = err.Error()
		return -1
	}
	lastErr = ""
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

//export Java_com_tunnelku_TunnelNative_TunnelLastError
func Java_com_tunnelku_TunnelNative_TunnelLastError(env *C.JNIEnv, class C.jclass) C.jstring {
	mu.Lock()
	s := lastErr
	mu.Unlock()
	cs := C.CString(s)
	defer C.free(unsafe.Pointer(cs))
	return C.tk_new_string(env, cs)
}

func main() {}
