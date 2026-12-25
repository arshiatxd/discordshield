#include <dlfcn.h>
#include <jni.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static pthread_mutex_t tunnel_mutex = PTHREAD_MUTEX_INITIALIZER;
static int tunnel_loaded = 0;
static int tunnel_running = 0;
static char tunnel_error[256] = "";
static int (*tunnel_main_from_str)(const unsigned char *, unsigned int, int) = NULL;
static void (*tunnel_quit)(void) = NULL;
static void (*tunnel_stats)(size_t *, size_t *, size_t *, size_t *) = NULL;

static void set_tunnel_error(const char *msg) {
    if (!msg || !msg[0]) {
        tunnel_error[0] = '\0';
        return;
    }
    snprintf(tunnel_error, sizeof(tunnel_error), "%s", msg);
}

static int ensure_tunnel_loaded(const char *lib_path) {
    if (tunnel_loaded) {
        return 0;
    }

    void *lib = NULL;
    if (lib_path && lib_path[0]) {
        lib = dlopen(lib_path, RTLD_NOW | RTLD_LOCAL);
    }
    if (!lib) {
        lib = dlopen("libhev-socks5-tunnel.so", RTLD_NOW | RTLD_LOCAL);
    }
    if (!lib) {
        const char *err = dlerror();
        set_tunnel_error(err ? err : "dlopen failed");
        return -10;
    }

    dlerror();
    tunnel_main_from_str = (int (*)(const unsigned char *, unsigned int, int))dlsym(lib, "hev_socks5_tunnel_main_from_str");
    tunnel_quit = (void (*)(void))dlsym(lib, "hev_socks5_tunnel_quit");
    tunnel_stats = (void (*)(size_t *, size_t *, size_t *, size_t *))dlsym(lib, "hev_socks5_tunnel_stats");

    if (!tunnel_main_from_str || !tunnel_quit) {
        const char *err = dlerror();
        set_tunnel_error(err ? err : "missing symbols");
        tunnel_main_from_str = NULL;
        tunnel_quit = NULL;
        tunnel_stats = NULL;
        return -11;
    }

    tunnel_loaded = 1;
    tunnel_error[0] = '\0';
    return 0;
}

JNIEXPORT jint JNICALL
Java_com_discordshield_app_core_TProxyNative_startTunnel(
    JNIEnv *env,
    __attribute__((unused)) jobject thiz,
    jstring libPath,
    jstring config,
    jint fd
) {
    if (!config || fd < 0) {
        pthread_mutex_lock(&tunnel_mutex);
        set_tunnel_error("invalid tunnel arguments");
        pthread_mutex_unlock(&tunnel_mutex);
        return -1;
    }

    const char *path_str = NULL;
    if (libPath) {
        path_str = (*env)->GetStringUTFChars(env, libPath, NULL);
    }

    pthread_mutex_lock(&tunnel_mutex);
    int load_rc = ensure_tunnel_loaded(path_str);
    if (load_rc != 0) {
        pthread_mutex_unlock(&tunnel_mutex);
        if (path_str) {
            (*env)->ReleaseStringUTFChars(env, libPath, path_str);
        }
        return load_rc;
    }
    int (*main_fn)(const unsigned char *, unsigned int, int) = tunnel_main_from_str;
    tunnel_running = 1;
    tunnel_error[0] = '\0';
    pthread_mutex_unlock(&tunnel_mutex);

    if (path_str) {
        (*env)->ReleaseStringUTFChars(env, libPath, path_str);
    }

    const char *cfg = (*env)->GetStringUTFChars(env, config, NULL);
    if (!cfg) {
        pthread_mutex_lock(&tunnel_mutex);
        tunnel_running = 0;
        set_tunnel_error("config read failed");
        pthread_mutex_unlock(&tunnel_mutex);
        return -2;
    }
    unsigned int cfg_len = (unsigned int)(*env)->GetStringUTFLength(env, config);
    int rc = main_fn((const unsigned char *)cfg, cfg_len, fd);
    (*env)->ReleaseStringUTFChars(env, config, cfg);

    pthread_mutex_lock(&tunnel_mutex);
    tunnel_running = 0;
    if (rc != 0 && tunnel_error[0] == '\0') {
        snprintf(tunnel_error, sizeof(tunnel_error), "exit code %d", rc);
    }
    pthread_mutex_unlock(&tunnel_mutex);

    return rc;
}

JNIEXPORT void JNICALL
Java_com_discordshield_app_core_TProxyNative_stopTunnel(__attribute__((unused)) JNIEnv *env, __attribute__((unused)) jobject thiz) {
    pthread_mutex_lock(&tunnel_mutex);
    void (*quit_fn)(void) = tunnel_quit;
    pthread_mutex_unlock(&tunnel_mutex);
    if (quit_fn) {
        quit_fn();
    }
}

JNIEXPORT jboolean JNICALL
Java_com_discordshield_app_core_TProxyNative_isTunnelRunning(__attribute__((unused)) JNIEnv *env, __attribute__((unused)) jobject thiz) {
    pthread_mutex_lock(&tunnel_mutex);
    jboolean running = tunnel_running ? JNI_TRUE : JNI_FALSE;
    pthread_mutex_unlock(&tunnel_mutex);
    return running;
}

JNIEXPORT jlongArray JNICALL
Java_com_discordshield_app_core_TProxyNative_getTunnelStats(JNIEnv *env, __attribute__((unused)) jobject thiz) {
    pthread_mutex_lock(&tunnel_mutex);
    void (*stats_fn)(size_t *, size_t *, size_t *, size_t *) = tunnel_stats;
    pthread_mutex_unlock(&tunnel_mutex);

    size_t tx_packets = 0;
    size_t tx_bytes = 0;
    size_t rx_packets = 0;
    size_t rx_bytes = 0;

    if (stats_fn) {
        stats_fn(&tx_packets, &tx_bytes, &rx_packets, &rx_bytes);
    }

    jlong values[4];
    values[0] = (jlong)tx_packets;
    values[1] = (jlong)tx_bytes;
    values[2] = (jlong)rx_packets;
    values[3] = (jlong)rx_bytes;

    jlongArray out = (*env)->NewLongArray(env, 4);
    if (!out) {
        return NULL;
    }
    (*env)->SetLongArrayRegion(env, out, 0, 4, values);
    return out;
}

JNIEXPORT jstring JNICALL
Java_com_discordshield_app_core_TProxyNative_getLastError(JNIEnv *env, __attribute__((unused)) jobject thiz) {
    char copy[256];
    pthread_mutex_lock(&tunnel_mutex);
    snprintf(copy, sizeof(copy), "%s", tunnel_error);
    pthread_mutex_unlock(&tunnel_mutex);
    return (*env)->NewStringUTF(env, copy);
}
