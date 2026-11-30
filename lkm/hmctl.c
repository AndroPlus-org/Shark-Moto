// SPDX-License-Identifier: GPL-2.0-only
// hmctl: minimal Hybrid Mount control tool (replaces `hybrid-mount vfs` CLI).
// Drives the hybridmount.ko keyring protocol directly: add_key("hybridmount",
// desc, &payload_addr, 8) where payload_addr points at a page-aligned
// struct hm_payload; the module reads it, acts, and writes back ->status.
// Needs CAP_SYS_ADMIN (run as root via `ksud debug su` / /dev/suu).
//
// Usage:
//   hmctl version                      # GET_VERSION -> "hm1" (doctor)
//   hmctl uid <uid>                    # ADD_UID = BLOCK uid (excluded from all rules)
//   hmctl add <v_path> <r_path> [dir]  # ADD_RULE (uid 0 = all): v_path backed by r_path
//   hmctl del <v_path>                 # DEL_RULE
//   hmctl module <moddir> <uid> [dry]  # map files under <moddir>/system to /system/...
//                                      # (uid 0 = all uids; dry = print only)
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#define HM_MAGIC 0x4859425249444D4FULL
enum {
    HM_CMD_UNSPEC = 0, HM_CMD_GET_VERSION, HM_CMD_ADD_RULE, HM_CMD_DEL_RULE,
    HM_CMD_ADD_UID, HM_CMD_DEL_UID, HM_CMD_CLEAR_ALL, HM_CMD_CLEAR_RULES,
    HM_CMD_CLEAR_UIDS, HM_CMD_GET_LIST, HM_CMD_GET_UIDS,
};
#define HM_FLAG_IS_DIR      (1u << 0)
#define HM_FLAG_VIRTUAL_DIR (1u << 1)
#define HM_FLAG_WHITEOUT    (1u << 2)
#define HM_FLAG_OPAQUE      (1u << 3)

struct hm_payload {
    uint64_t magic; uint32_t cmd; uint32_t target_uid; int32_t status;
    uint32_t arg1; uint32_t data_size; char buffer[4068];
} __attribute__((packed));
struct hm_rule_hdr {
    uint32_t flags; uint32_t uid; uint16_t v_len; uint16_t r_len;
} __attribute__((packed));

static struct hm_payload *P;

static int hm_call(void)
{
    uint64_t addr = (uint64_t)(uintptr_t)P;
    long r;

    P->magic = HM_MAGIC;
    errno = 0;
    /* add_key returns -ECANCELED from the module's preparse by design; the
     * real result is in P->status. */
    r = syscall(SYS_add_key, "hybridmount", "hm", &addr, (size_t)8,
                (int)-3 /* KEY_SPEC_SESSION_KEYRING */);
    if (r < 0 && errno != ECANCELED)
    {
        fprintf(stderr, "add_key errno=%d (%s)\n", errno, strerror(errno));
        return -1;
    }
    return 0;
}

static int cmd_version(void)
{
    memset(P, 0, sizeof(*P));
    P->cmd = HM_CMD_GET_VERSION;
    if (hm_call())
        return 1;
    printf("version: %.*s status=%d\n", (int)P->data_size, P->buffer,
           P->status);
    return 0;
}

static int cmd_uid(uint32_t uid)
{
    memset(P, 0, sizeof(*P));
    P->cmd = HM_CMD_ADD_UID;
    P->target_uid = uid;
    if (hm_call())
        return 1;
    printf("add_uid %u status=%d\n", uid, P->status);
    return P->status ? 1 : 0;
}

static int add_rule(const char *v, const char *r, uint32_t flags, uint32_t uid)
{
    size_t vl = strlen(v), rl = strlen(r), need;
    struct hm_rule_hdr h;

    need = sizeof(h) + vl + rl;
    memset(P, 0, sizeof(*P));
    P->cmd = HM_CMD_ADD_RULE;
    if (need > sizeof(P->buffer))
    {
        fprintf(stderr, "rule too long\n");
        return 1;
    }
    h.flags = flags;
    h.uid = uid;
    h.v_len = (uint16_t)vl;
    h.r_len = (uint16_t)rl;
    memcpy(P->buffer, &h, sizeof(h));
    memcpy(P->buffer + sizeof(h), v, vl);
    memcpy(P->buffer + sizeof(h) + vl, r, rl);
    P->data_size = (uint32_t)need;
    P->arg1 = 0;
    if (hm_call())
        return 1;
    printf("add_rule v=%s r=%s flags=%#x uid=%u status=%d arg1=%u\n",
           v, r, flags, uid, P->status, P->arg1);
    return P->status ? 1 : 0;
}

static int cmd_del(const char *v, uint32_t uid)
{
    /* struct hm_del_hdr { u32 uid; u16 v_len; } + v_path */
    size_t vl = strlen(v);
    char *b = P->buffer;

    memset(P, 0, sizeof(*P));
    P->cmd = HM_CMD_DEL_RULE;
    *(uint32_t *)b = uid;
    *(uint16_t *)(b + 4) = (uint16_t)vl;
    memcpy(b + 6, v, vl);
    P->data_size = (uint32_t)(6 + vl);
    if (hm_call())
        return 1;
    printf("del_rule v=%s status=%d\n", v, P->status);
    return P->status ? 1 : 0;
}

static int g_dry;

static int is_marker(const char *n)
{
    return !strcmp(n, ".") || !strcmp(n, "..") ||
           !strcmp(n, ".placeholder") || !strcmp(n, ".replace");
}

/* Does the module dir hold at least one real (non-marker) file? */
static int has_content(const char *path)
{
    DIR *d = opendir(path);
    struct dirent *e;
    int found = 0;

    if (!d)
        return 0;
    while (!found && (e = readdir(d)))
    {
        char p[4096];
        struct stat st;

        if (is_marker(e->d_name))
            continue;
        snprintf(p, sizeof(p), "%s/%s", path, e->d_name);
        if (stat(p, &st))
            continue;
        found = S_ISDIR(st.st_mode) ? has_content(p) : 1;
    }
    closedir(d);
    return found;
}

/* Walk <moddir>/system and add one rule per entry mapping /system/<rel> to the
 * module's backing file.  Directories that do not exist on the real fs get
 * HM_FLAG_IS_DIR|VIRTUAL_DIR; directories that already exist (incl. symlinks
 * such as /system/product -> /product) are only recursed into, never shadowed
 * by a virtual dir rule.  Placeholder marker files are skipped. */
static int map_dir(const char *modsys, const char *rel, uint32_t uid)
{
    char rpath[4096], vpath[4096];
    DIR *d;
    struct dirent *e;
    int rc = 0;

    snprintf(rpath, sizeof(rpath), "%s%s", modsys, rel);
    d = opendir(rpath);
    if (!d)
        return 0;
    while ((e = readdir(d)))
    {
        char crel[4096];
        struct stat st;

        struct stat vst;

        if (is_marker(e->d_name))
            continue;
        snprintf(crel, sizeof(crel), "%s/%s", rel, e->d_name);
        snprintf(rpath, sizeof(rpath), "%s%s", modsys, crel);
        snprintf(vpath, sizeof(vpath), "/system%s", crel);
        if (stat(rpath, &st))
            continue;
        if (S_ISDIR(st.st_mode))
        {
            if (lstat(vpath, &vst) == 0)
                printf("skip-dir (exists) %s\n", vpath);
            else if (!has_content(rpath))
            {
                printf("skip-dir (empty) %s\n", vpath);
                continue;
            }
            else if (g_dry)
                printf("dry dir  %s <- %s\n", vpath, rpath);
            else
                add_rule(vpath, rpath, HM_FLAG_IS_DIR | HM_FLAG_VIRTUAL_DIR, uid);
            rc |= map_dir(modsys, crel, uid);
        }
        else if (g_dry)
        {
            printf("dry file %s <- %s (%s)\n", vpath, rpath,
                   lstat(vpath, &vst) == 0 ? "override" : "new");
        }
        else
        {
            rc |= add_rule(vpath, rpath, 0, uid);
        }
    }
    closedir(d);
    return rc;
}

int main(int argc, char **argv)
{
    int rc;

    P = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (P == MAP_FAILED)
    {
        perror("mmap");
        return 1;
    }
    if (argc < 2)
    {
        fprintf(stderr, "usage: hmctl version|uid <u>|add <v> <r> [dir]|"
                        "del <v>|module <moddir> <uid>\n");
        return 2;
    }
    if (!strcmp(argv[1], "version"))
        rc = cmd_version();
    else if (!strcmp(argv[1], "uid") && argc == 3)
        rc = cmd_uid((uint32_t)strtoul(argv[2], NULL, 0));
    else if (!strcmp(argv[1], "add") && argc >= 4)
        rc = add_rule(argv[2], argv[3],
                      (argc > 4 && !strcmp(argv[4], "dir"))
                          ? (HM_FLAG_IS_DIR | HM_FLAG_VIRTUAL_DIR) : 0,
                      0);
    else if (!strcmp(argv[1], "del") && argc == 3)
        rc = cmd_del(argv[2], 0);
    else if (!strcmp(argv[1], "module") && (argc == 4 || argc == 5))
    {
        char modsys[4096];
        /* Rule target uid: 0 = visible to every uid.  Do NOT call ADD_UID
         * here: in hybridmount the uid list is a blocklist (uids excluded
         * from all rules), not an allowlist. */
        uint32_t uid = (uint32_t)strtoul(argv[3], NULL, 0);

        g_dry = (argc == 5 && !strcmp(argv[4], "dry"));
        snprintf(modsys, sizeof(modsys), "%s/system", argv[2]);
        rc = map_dir(modsys, "", uid);
    }
    else
    {
        fprintf(stderr, "bad args\n");
        rc = 2;
    }
    return rc;
}
