#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <jni.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "byedpi/error.h"
#include "byedpi/params.h"

extern int server_fd;
extern struct params params;
extern struct packet fake_tls;
extern struct packet fake_http;
extern struct packet fake_udp;
int main(int argc, char **argv);

static pthread_mutex_t proxy_mutex = PTHREAD_MUTEX_INITIALIZER;
static int defaults_saved = 0;
static struct params default_params;
static struct packet default_fake_tls;
static struct packet default_fake_http;
static struct packet default_fake_udp;
static int proxy_running = 0;

int __wrap_daemon(__attribute__((unused)) int nochdir, __attribute__((unused)) int noclose) {
    errno = EPERM;
    return -1;
}

static void reset_engine_state(void) {
    if (!defaults_saved) {
        memcpy(&default_params, &params, sizeof(params));
        memcpy(&default_fake_tls, &fake_tls, sizeof(fake_tls));
        memcpy(&default_fake_http, &fake_http, sizeof(fake_http));
        memcpy(&default_fake_udp, &fake_udp, sizeof(fake_udp));
        defaults_saved = 1;
    } else {
        memcpy(&params, &default_params, sizeof(params));
        memcpy(&fake_tls, &default_fake_tls, sizeof(fake_tls));
        memcpy(&fake_http, &default_fake_http, sizeof(fake_http));
        memcpy(&fake_udp, &default_fake_udp, sizeof(fake_udp));
    }
    optind = 1;
    opterr = 0;
    optreset = 1;
    server_fd = -1;
}

JNIEXPORT jint JNICALL
Java_com_discordshield_app_core_ByeDpiNative_jniStartProxy(JNIEnv *env, __attribute__((unused)) jobject thiz, jobjectArray args) {
    if (!args) {
        return -1;
    }

    int argc = (*env)->GetArrayLength(env, args);
    if (argc <= 0) {
        return -1;
    }

    char **argv = calloc((size_t)argc + 1, sizeof(char *));
    if (!argv) {
        return -1;
    }

    int result = -1;
    for (int i = 0; i < argc; i++) {
        jstring arg = (jstring)(*env)->GetObjectArrayElement(env, args, i);
        if (!arg) {
            goto cleanup;
        }
        const char *str = (*env)->GetStringUTFChars(env, arg, NULL);
        if (str) {
            argv[i] = strdup(str);
            (*env)->ReleaseStringUTFChars(env, arg, str);
        }
        (*env)->DeleteLocalRef(env, arg);
        if (!argv[i]) {
            goto cleanup;
        }
    }

    pthread_mutex_lock(&proxy_mutex);
    if (proxy_running) {
        pthread_mutex_unlock(&proxy_mutex);
        goto cleanup;
    }
    reset_engine_state();
    proxy_running = 1;
    pthread_mutex_unlock(&proxy_mutex);

    result = main(argc, argv);

    pthread_mutex_lock(&proxy_mutex);
    proxy_running = 0;
    server_fd = -1;
    pthread_mutex_unlock(&proxy_mutex);

cleanup:
    for (int i = 0; i < argc; i++) {
        free(argv[i]);
    }
    free(argv);
    return result;
}

JNIEXPORT jint JNICALL
Java_com_discordshield_app_core_ByeDpiNative_jniStopProxy(__attribute__((unused)) JNIEnv *env, __attribute__((unused)) jobject thiz) {
    pthread_mutex_lock(&proxy_mutex);
    int fd = proxy_running ? server_fd : -1;
    pthread_mutex_unlock(&proxy_mutex);
    if (fd >= 0) {
        shutdown(fd, SHUT_RDWR);
        return 0;
    }
    return -1;
}

JNIEXPORT jboolean JNICALL
Java_com_discordshield_app_core_ByeDpiNative_jniIsRunning(__attribute__((unused)) JNIEnv *env, __attribute__((unused)) jobject thiz) {
    pthread_mutex_lock(&proxy_mutex);
    jboolean running = proxy_running ? JNI_TRUE : JNI_FALSE;
    pthread_mutex_unlock(&proxy_mutex);
    return running;
}

JNIEXPORT jint JNICALL
Java_com_discordshield_app_core_ByeDpiNative_jniSendUdpWithTtl(
    JNIEnv *env,
    __attribute__((unused)) jobject thiz,
    jint fd,
    jbyteArray data,
    jint length,
    jstring host,
    jint port,
    jint ttl
) {
    if (fd < 0 || !data || !host || length <= 0 || port <= 0 || port > 65535) {
        return -1;
    }

    const char *host_str = (*env)->GetStringUTFChars(env, host, NULL);
    if (!host_str) {
        return -1;
    }

    struct sockaddr_storage dst;
    memset(&dst, 0, sizeof(dst));
    socklen_t dst_len = 0;
    int is_ipv6 = 0;

    struct sockaddr_in *in4 = (struct sockaddr_in *)&dst;
    if (inet_pton(AF_INET, host_str, &in4->sin_addr) == 1) {
        in4->sin_family = AF_INET;
        in4->sin_port = htons((uint16_t)port);
        dst_len = sizeof(struct sockaddr_in);
    } else {
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&dst;
        if (inet_pton(AF_INET6, host_str, &in6->sin6_addr) == 1) {
            in6->sin6_family = AF_INET6;
            in6->sin6_port = htons((uint16_t)port);
            dst_len = sizeof(struct sockaddr_in6);
            is_ipv6 = 1;
        }
    }

    (*env)->ReleaseStringUTFChars(env, host, host_str);
    if (dst_len == 0) {
        return -1;
    }

    jbyte *buf = (*env)->GetByteArrayElements(env, data, NULL);
    if (!buf) {
        return -1;
    }

    int saved_ttl = -1;
    socklen_t opt_len = sizeof(saved_ttl);
    int opt_level = is_ipv6 ? IPPROTO_IPV6 : IPPROTO_IP;
    int opt_name = is_ipv6 ? IPV6_UNICAST_HOPS : IP_TTL;

    if (ttl > 0 && ttl <= 255) {
        if (getsockopt(fd, opt_level, opt_name, &saved_ttl, &opt_len) != 0) {
            saved_ttl = -1;
        }
        int new_ttl = ttl;
        setsockopt(fd, opt_level, opt_name, &new_ttl, sizeof(new_ttl));
    }

    ssize_t sent = sendto(fd, buf, (size_t)length, 0, (struct sockaddr *)&dst, dst_len);

    if (saved_ttl > 0) {
        setsockopt(fd, opt_level, opt_name, &saved_ttl, sizeof(saved_ttl));
    }

    (*env)->ReleaseByteArrayElements(env, data, buf, JNI_ABORT);
    return (jint)sent;
}
