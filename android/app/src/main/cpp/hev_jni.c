#include <dlfcn.h>
#include <jni.h>
#include <pthread.h>

static pthread_once_t tunnel_once = PTHREAD_ONCE_INIT;
static int (*tunnel_main_from_str)(const unsigned char *, unsigned int, int);
static void (*tunnel_quit)(void);

static void load_tunnel_library(void) {
    void *lib = dlopen("libhev-socks5-tunnel.so", RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        return;
    }

    tunnel_main_from_str = (int (*)(const unsigned char *, unsigned int, int))dlsym(lib, "hev_socks5_tunnel_main_from_str");
    tunnel_quit = (void (*)(void))dlsym(lib, "hev_socks5_tunnel_quit");
}

JNIEXPORT jint JNICALL
Java_com_discordshield_app_core_TProxyNative_startTunnel(JNIEnv *env, __attribute__((unused)) jobject thiz, jstring config, jint fd) {
    pthread_once(&tunnel_once, load_tunnel_library);
    if (!tunnel_main_from_str || !tunnel_quit || !config || fd < 0) {
        return -1;
    }

    const char *cfg = (*env)->GetStringUTFChars(env, config, NULL);
    if (!cfg) {
        return -1;
    }
    unsigned int cfg_len = (unsigned int)(*env)->GetStringUTFLength(env, config);
    int rc = tunnel_main_from_str((const unsigned char *)cfg, cfg_len, fd);
    (*env)->ReleaseStringUTFChars(env, config, cfg);
    return rc;
}

JNIEXPORT void JNICALL
Java_com_discordshield_app_core_TProxyNative_stopTunnel(__attribute__((unused)) JNIEnv *env, __attribute__((unused)) jobject thiz) {
    pthread_once(&tunnel_once, load_tunnel_library);
    if (tunnel_quit) {
        tunnel_quit();
    }
}
