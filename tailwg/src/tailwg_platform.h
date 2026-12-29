#ifndef TAILWG_PLATFORM_H
#define TAILWG_PLATFORM_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>

typedef CRITICAL_SECTION tailwg_mutex_t;
static inline void tailwg_mutex_init(tailwg_mutex_t *m) { InitializeCriticalSection(m); }
static inline void tailwg_mutex_destroy(tailwg_mutex_t *m) { DeleteCriticalSection(m); }
static inline void tailwg_mutex_lock(tailwg_mutex_t *m) { EnterCriticalSection(m); }
static inline void tailwg_mutex_unlock(tailwg_mutex_t *m) { LeaveCriticalSection(m); }

#define tailwg_stricmp _stricmp
#define tailwg_strnicmp _strnicmp

#else
#include <arpa/inet.h>
#include <pthread.h>
#include <strings.h>
#include <time.h>

typedef pthread_mutex_t tailwg_mutex_t;
static inline void tailwg_mutex_init(tailwg_mutex_t *m) { pthread_mutex_init(m, NULL); }
static inline void tailwg_mutex_destroy(tailwg_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void tailwg_mutex_lock(tailwg_mutex_t *m) { pthread_mutex_lock(m); }
static inline void tailwg_mutex_unlock(tailwg_mutex_t *m) { pthread_mutex_unlock(m); }

#define tailwg_stricmp strcasecmp
#define tailwg_strnicmp strncasecmp
#endif

uint64_t tailwg_now_ms(void);
void tailwg_tai64n_now(uint8_t out[12]);

static inline uint32_t tailwg_load_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t tailwg_load_le64(const uint8_t *p)
{
    return (uint64_t)tailwg_load_le32(p) | ((uint64_t)tailwg_load_le32(p + 4) << 32);
}

static inline void tailwg_store_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void tailwg_store_le64(uint8_t *p, uint64_t v)
{
    tailwg_store_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    tailwg_store_le32(p + 4, (uint32_t)(v >> 32));
}

static inline uint16_t tailwg_load_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t tailwg_load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static inline void tailwg_store_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static inline void tailwg_store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static inline void tailwg_store_be64(uint8_t *p, uint64_t v)
{
    tailwg_store_be32(p, (uint32_t)(v >> 32));
    tailwg_store_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

#endif /* TAILWG_PLATFORM_H */
