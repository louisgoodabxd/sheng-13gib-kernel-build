/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Host unit test compiling the actual patched DarwinBoot.c (8544957 + darwinboot-16g-aligned-8544957.patch)
 * with minimal EDK2 shims under GCC -Wall -Wextra -Werror -fsanitize=address,undefined. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Minimal EDK2 types & macros needed by DarwinBoot.c ---- */
typedef uint8_t   UINT8;
typedef uint16_t  UINT16;
typedef uint32_t  UINT32;
typedef uint64_t  UINT64;
typedef uintptr_t UINTN;
typedef char      CHAR8;
typedef uint16_t  CHAR16;
typedef int       BOOLEAN;
typedef void      VOID;
typedef uint64_t  EFI_PHYSICAL_ADDRESS;
typedef uint64_t  EFI_VIRTUAL_ADDRESS;
typedef uint64_t  EFI_STATUS;
typedef void     *EFI_HANDLE;

#define IN
#define OUT
#define OPTIONAL
#define CONST const
#define STATIC static
#define EFIAPI
#define TRUE 1
#define FALSE 0
#define MAX_UINT64 UINT64_MAX
#define MAX_UINTN  UINTPTR_MAX
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define OFFSET_OF(Type, Field) __builtin_offsetof(Type, Field)
#define STATIC_ASSERT _Static_assert

#define EFI_PAGE_SIZE 0x1000ULL
#define EFI_PAGE_MASK 0xFFFULL
#define EFI_PAGES_TO_SIZE(p) ((UINT64)(p) * EFI_PAGE_SIZE)
#define EFI_SIZE_TO_PAGES(s) (((UINT64)(s) + EFI_PAGE_MASK) >> 12)
#define ALIGN_VALUE(Value, Alignment) (((Value) + ((Alignment) - 1)) & ~((UINT64)(Alignment) - 1))

#define SIZE_16KB  (16ULL * 1024ULL)
#define SIZE_1MB   (1ULL * 1024ULL * 1024ULL)
#define SIZE_2MB   (2ULL * 1024ULL * 1024ULL)
#define SIZE_16MB  (16ULL * 1024ULL * 1024ULL)
#define SIZE_32MB  (32ULL * 1024ULL * 1024ULL)
#define SIZE_64MB  (64ULL * 1024ULL * 1024ULL)
#define SIZE_128MB (128ULL * 1024ULL * 1024ULL)
#define SIZE_256MB (256ULL * 1024ULL * 1024ULL)

#define EFI_SUCCESS           0ULL
#define EFI_ERROR_BIT         (1ULL << 63)
#define EFI_LOAD_ERROR        (EFI_ERROR_BIT | 1ULL)
#define EFI_INVALID_PARAMETER (EFI_ERROR_BIT | 2ULL)
#define EFI_UNSUPPORTED       (EFI_ERROR_BIT | 3ULL)
#define EFI_BAD_BUFFER_SIZE   (EFI_ERROR_BIT | 4ULL)
#define EFI_BUFFER_TOO_SMALL  (EFI_ERROR_BIT | 5ULL)
#define EFI_OUT_OF_RESOURCES  (EFI_ERROR_BIT | 9ULL)
#define EFI_DEVICE_ERROR      (EFI_ERROR_BIT | 7ULL)
#define EFI_NOT_FOUND         (EFI_ERROR_BIT | 14ULL)
#define EFI_ABORTED           (EFI_ERROR_BIT | 21ULL)
#define EFI_COMPROMISED_DATA  (EFI_ERROR_BIT | 33ULL)
#define EFI_ALREADY_STARTED   (EFI_ERROR_BIT | 20ULL)
#define EFI_ERROR(s)          (((s) & EFI_ERROR_BIT) != 0)

#define DEBUG_ERROR 0x80000000U
#define DEBUG(x) ((void)0)
#define Print(...) ((void)0)
#define CpuDeadLoop() abort()

typedef struct { uint32_t d1; uint16_t d2, d3; uint8_t d4[8]; } EFI_GUID;
static EFI_GUID gEfiFileInfoGuid = {0};
static EFI_GUID gEfiGraphicsOutputProtocolGuid = {0};
static EFI_GUID gEfiSimpleFileSystemProtocolGuid = {0};
static EFI_GUID gEfiLoadedImageProtocolGuid = {0};
static EFI_GUID gUniXNULoaderProtocolGuid = {0};

enum {
  EfiReservedMemoryType = 0,
  EfiLoaderCode = 1,
  EfiLoaderData = 2,
  EfiBootServicesCode = 3,
  EfiBootServicesData = 4,
  EfiRuntimeServicesCode = 5,
  EfiRuntimeServicesData = 6,
  EfiConventionalMemory = 7,
  EfiUnusableMemory = 8,
  EfiACPIReclaimMemory = 9,
  EfiACPIMemoryNVS = 10,
  EfiMemoryMappedIO = 11,
  EfiMemoryMappedIOPortSpace = 12,
  EfiPalCode = 13,
  EfiPersistentMemory = 14
};

enum { AllocateAnyPages = 0, AllocateMaxAddress = 1, AllocateAddress = 2 };

typedef struct {
  UINT32               Type;
  UINT32               Pad;
  EFI_PHYSICAL_ADDRESS PhysicalStart;
  EFI_VIRTUAL_ADDRESS  VirtualStart;
  UINT64               NumberOfPages;
  UINT64               Attribute;
} EFI_MEMORY_DESCRIPTOR;

typedef enum {
  PixelRedGreenBlueReserved8BitPerColor = 0,
  PixelBlueGreenRedReserved8BitPerColor = 1
} EFI_GRAPHICS_PIXEL_FORMAT;

typedef struct {
  UINT32                    Version;
  UINT32                    HorizontalResolution;
  UINT32                    VerticalResolution;
  EFI_GRAPHICS_PIXEL_FORMAT PixelFormat;
  UINT32                    PixelInformation[4];
  UINT32                    PixelsPerScanLine;
} EFI_GRAPHICS_OUTPUT_MODE_INFORMATION;

typedef struct {
  UINT32                               MaxMode;
  UINT32                               Mode;
  EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *Info;
  UINTN                                SizeOfInfo;
  EFI_PHYSICAL_ADDRESS                 FrameBufferBase;
  UINTN                                FrameBufferSize;
} EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE;

typedef struct {
  void                              *QueryMode;
  void                              *SetMode;
  void                              *Blt;
  EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE *Mode;
} EFI_GRAPHICS_OUTPUT_PROTOCOL;

#define EFI_FILE_MODE_READ 1
#define EFI_FILE_DIRECTORY 0x10

typedef struct _EFI_FILE_PROTOCOL EFI_FILE_PROTOCOL;
struct _EFI_FILE_PROTOCOL {
  UINT64 Revision;
  EFI_STATUS (*Open)(EFI_FILE_PROTOCOL *, EFI_FILE_PROTOCOL **, CHAR16 *, UINT64, UINT64);
  EFI_STATUS (*Close)(EFI_FILE_PROTOCOL *);
  void *Delete;
  EFI_STATUS (*Read)(EFI_FILE_PROTOCOL *, UINTN *, VOID *);
  void *Write, *GetPosition, *SetPosition;
  EFI_STATUS (*GetInfo)(EFI_FILE_PROTOCOL *, EFI_GUID *, UINTN *, VOID *);
};

typedef struct {
  UINT64 Size;
  UINT64 FileSize;
  UINT64 PhysicalSize;
  UINT64 Attribute;
} EFI_FILE_INFO;

typedef struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;
struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL {
  UINT64 Revision;
  EFI_STATUS (*OpenVolume)(EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *, EFI_FILE_PROTOCOL **);
};

typedef struct {
  EFI_STATUS (*Unload)(EFI_HANDLE);
} EFI_LOADED_IMAGE_PROTOCOL;

#define UNIXNU_LOADER_REVISION 1
typedef struct _UNIXNU_LOADER_PROTOCOL UNIXNU_LOADER_PROTOCOL;
typedef struct {
  EFI_HANDLE    Volume;
  CONST CHAR16 *KernelPath;
  CONST CHAR16 *BootArgs;
  CONST VOID   *Ramdisk;
  UINTN         RamdiskSize;
  UINTN         KextCount;
  CONST VOID   *DeviceTree;
  UINTN         DeviceTreeSize;
} UNIXNU_LOADER_BOOT_REQUEST;

struct _UNIXNU_LOADER_PROTOCOL {
  UINT32 Revision;
  EFI_STATUS (EFIAPI *Boot)(UNIXNU_LOADER_PROTOCOL *, CONST UNIXNU_LOADER_BOOT_REQUEST *);
};

/* ---- Library helpers ---- */
static inline VOID ZeroMem(VOID *Buf, UINTN Len) { memset(Buf, 0, Len); }
static inline VOID CopyMem(VOID *Dst, CONST VOID *Src, UINTN Len) { memcpy(Dst, Src, Len); }
static inline int CompareMem(CONST VOID *A, CONST VOID *B, UINTN Len) { return memcmp(A, B, Len); }
static inline VOID *ScanMem8(CONST VOID *Buf, UINTN Len, UINT8 Val) { return memchr(Buf, Val, Len); }
static inline int AsciiStrCmp(CONST CHAR8 *A, CONST CHAR8 *B) { return strcmp(A, B); }
static inline UINT32 ReadUnaligned32(CONST UINT32 *P) { UINT32 v; memcpy(&v, P, 4); return v; }
static inline UINT64 ReadUnaligned64(CONST UINT64 *P) { UINT64 v; memcpy(&v, P, 8); return v; }
static inline UINT64 WriteUnaligned64(UINT64 *P, UINT64 V) { memcpy(P, &V, 8); return V; }
static inline VOID *AllocatePool(UINTN Size) { return malloc(Size ? Size : 1); }
static inline VOID *AllocateZeroPool(UINTN Size) { return calloc(1, Size ? Size : 1); }
static inline VOID FreePool(VOID *P) { free(P); }
static inline UINTN StrSize(CONST CHAR16 *S) { UINTN n = 0; while (S[n]) n++; return (n + 1) * sizeof(CHAR16); }
static inline void StrCatS(CHAR16 *Dst, UINTN Max, CONST CHAR16 *Src) {
  UINTN i = 0, j = 0;
  while (i < Max && Dst[i]) i++;
  while (i + 1 < Max && Src[j]) Dst[i++] = Src[j++];
  if (i < Max) Dst[i] = 0;
}
static inline UINTN UnicodeSPrint(CHAR16 *Buf, UINTN BufSize, CONST CHAR16 *Fmt, ...) {
  (void)Fmt;
  if (BufSize >= sizeof(CHAR16)) Buf[0] = 0;
  return 0;
}

/* ---- Mock Boot Services ---- */
static EFI_MEMORY_DESCRIPTOR gMockMap[64];
static UINTN gMockMapCount = 0;
static int gLastAllocCalled = 0;
static EFI_PHYSICAL_ADDRESS gLastAllocAddr = 0;
static UINTN gLastAllocPages = 0;
static int gMockAllocShouldFail = 0;

static EFI_STATUS MockGetMemoryMap(UINTN *Size, EFI_MEMORY_DESCRIPTOR *Map, UINTN *Key, UINTN *DescSize, UINT32 *DescVer) {
  UINTN needed = gMockMapCount * sizeof(EFI_MEMORY_DESCRIPTOR);
  *DescSize = sizeof(EFI_MEMORY_DESCRIPTOR);
  *DescVer = 1;
  *Key = 1;
  if (*Size < needed) {
    *Size = needed;
    return EFI_BUFFER_TOO_SMALL;
  }
  memcpy(Map, gMockMap, needed);
  *Size = needed;
  return EFI_SUCCESS;
}

static EFI_STATUS MockAllocatePages(int Type, int MemType, UINTN Pages, EFI_PHYSICAL_ADDRESS *Addr) {
  (void)Type;
  (void)MemType;
  if (gMockAllocShouldFail) return EFI_OUT_OF_RESOURCES;
  /* Verify the requested [Addr, Addr + Pages*4K) lies strictly within EfiConventionalMemory! */
  UINT64 start = *Addr;
  UINT64 end = start + EFI_PAGES_TO_SIZE(Pages);
  UINT64 cur = start;
  while (cur < end) {
    int found = 0;
    for (UINTN i = 0; i < gMockMapCount; i++) {
      if (gMockMap[i].Type != EfiConventionalMemory || gMockMap[i].NumberOfPages == 0) continue;
      UINT64 ds = gMockMap[i].PhysicalStart;
      UINT64 de = ds + EFI_PAGES_TO_SIZE(gMockMap[i].NumberOfPages);
      if (ds <= cur && de > cur) {
        cur = (de < end) ? de : end;
        found = 1;
        break;
      }
    }
    if (!found) {
      fprintf(stderr, "MOCK ALLOC REJECT: 0x%llx..0x%llx not fully EfiConventionalMemory (gap at 0x%llx)\n",
              (unsigned long long)start, (unsigned long long)end, (unsigned long long)cur);
      return EFI_OUT_OF_RESOURCES;
    }
  }
  gLastAllocCalled++;
  gLastAllocAddr = start;
  gLastAllocPages = Pages;
  return EFI_SUCCESS;
}

static EFI_STATUS MockFreePages(EFI_PHYSICAL_ADDRESS Addr, UINTN Pages) {
  (void)Addr;
  (void)Pages;
  return EFI_SUCCESS;
}

static EFI_STATUS MockLocateProtocol(EFI_GUID *G, VOID *R, VOID **If) {
  (void)G; (void)R; *If = NULL;
  return EFI_NOT_FOUND;
}

static EFI_STATUS MockHandleProtocol(EFI_HANDLE H, EFI_GUID *G, VOID **If) {
  (void)H; (void)G; *If = NULL;
  return EFI_UNSUPPORTED;
}

static EFI_STATUS MockExitBootServices(EFI_HANDLE H, UINTN Key) { (void)H; (void)Key; return EFI_SUCCESS; }
static EFI_STATUS MockInstall(EFI_HANDLE *H, ...) { (void)H; return EFI_SUCCESS; }
static EFI_STATUS MockUninstall(EFI_HANDLE H, ...) { (void)H; return EFI_SUCCESS; }

typedef struct {
  EFI_STATUS (*GetMemoryMap)(UINTN *, EFI_MEMORY_DESCRIPTOR *, UINTN *, UINTN *, UINT32 *);
  EFI_STATUS (*AllocatePages)(int, int, UINTN, EFI_PHYSICAL_ADDRESS *);
  EFI_STATUS (*FreePages)(EFI_PHYSICAL_ADDRESS, UINTN);
  EFI_STATUS (*LocateProtocol)(EFI_GUID *, VOID *, VOID **);
  EFI_STATUS (*HandleProtocol)(EFI_HANDLE, EFI_GUID *, VOID **);
  EFI_STATUS (*ExitBootServices)(EFI_HANDLE, UINTN);
  EFI_STATUS (*InstallMultipleProtocolInterfaces)(EFI_HANDLE *, ...);
  EFI_STATUS (*UninstallMultipleProtocolInterfaces)(EFI_HANDLE, ...);
} MOCK_BS;

typedef struct { EFI_HANDLE ConsoleOutHandle; } MOCK_ST;
typedef MOCK_ST EFI_SYSTEM_TABLE;

static MOCK_BS gMockBs = {
  MockGetMemoryMap, MockAllocatePages, MockFreePages,
  MockLocateProtocol, MockHandleProtocol, MockExitBootServices,
  MockInstall, MockUninstall
};
static MOCK_BS *gBS = &gMockBs;
static MOCK_ST gMockSt = { NULL };
static MOCK_ST *gST = &gMockSt;

UINT64 EFIAPI DarwinCurrentEl(VOID) { return 4; }
VOID EFIAPI DarwinEnter(UINT64 Args, UINT64 Entry, UINT64 Memory, UINT64 Size, UINT64 VideoBase, UINT64 VideoBytes) {
  (void)Args; (void)Entry; (void)Memory; (void)Size; (void)VideoBase; (void)VideoBytes;
}

/* Override READ_SYSREG on x86_64/host builds by defining a harmless stub after DarwinBoot.c defines it?
 * Instead, include patched DarwinBoot.c directly with a wrapper around inline asm in READ_SYSREG. */
#define __asm__ __asm_unused__
/* Actually DarwinBoot.c only uses __asm__ inside READ_SYSREG on lines 810-813 inside Boot()!
 * We provide a tiny macro via -D in the test compiler or wrap only READ_SYSREG after include. */
#undef __asm__

/* Include the actual patched DarwinBoot.c! We pass -DHOST_DARWINBOOT_TEST and stub READ_SYSREG via a thin header shim
 * placed in -I temp dir so DarwinBoot.c itself needs ZERO test-only edits! */
#include "DarwinBoot.c"

static void set_map(const EFI_MEMORY_DESCRIPTOR *descs, UINTN count) {
  assert(count <= ARRAY_SIZE(gMockMap));
  memcpy(gMockMap, descs, count * sizeof(EFI_MEMORY_DESCRIPTOR));
  gMockMapCount = count;
  gLastAllocCalled = 0;
  gLastAllocAddr = 0;
  gLastAllocPages = 0;
  gMockAllocShouldFail = 0;
}

static EFI_MEMORY_DESCRIPTOR mk_desc(UINT32 type, UINT64 start, UINT64 bytes) {
  EFI_MEMORY_DESCRIPTOR d;
  memset(&d, 0, sizeof(d));
  d.Type = type;
  d.PhysicalStart = start;
  d.NumberOfPages = bytes / EFI_PAGE_SIZE;
  return d;
}

static void test_window_size_valid(void) {
  const unsigned long long yes[] = {
    0x10000000ULL, 0xe0000000ULL, 0x100000000ULL, 0x130000000ULL,
    0x200000000ULL, 0x340000000ULL, 0x400000000ULL
  };
  const unsigned long long no[] = {
    0ULL, 0xfffffffULL, 0x10000001ULL, 0x130001000ULL,
    0x340001000ULL, 0x400200000ULL, ~0ULL
  };
  for (size_t i = 0; i < ARRAY_SIZE(yes); i++) assert(DarwinWindowSizeValid(yes[i]));
  for (size_t i = 0; i < ARRAY_SIZE(no); i++) assert(!DarwinWindowSizeValid(no[i]));
  printf("PASS test_window_size_valid\n");
}

static void test_fast_path(void) {
  KERNEL k; memset(&k, 0, sizeof(k));
  k.Base = 0xfffffff007004000ULL;
  k.End = k.Base + 0x08940000ULL;
  EFI_MEMORY_DESCRIPTOR m[] = { mk_desc(EfiConventionalMemory, 0x40000000ULL, 0x20000000ULL) };
  set_map(m, ARRAY_SIZE(m));

  EXCLUDED_RANGE excl[64]; memset(excl, 0, sizeof(excl));
  EFI_PHYSICAL_ADDRESS addr = 0;
  UINT64 alloc = 0, wout = 0, aout = 0, fout = 0;
  UINTN ecnt = 99;
  EFI_STATUS st = AllocateWindow(&k, 0x10000000ULL, 0x0b000000ULL, excl, 64,
                                 &addr, &alloc, &wout, &aout, &fout, &ecnt);
  assert(st == EFI_SUCCESS);
  assert(addr == 0x40004000ULL);
  assert(((k.Base ^ addr) & (BLOCK_SIZE - 1)) == 0);
  assert(alloc == 0x10000000ULL);
  assert(wout == 0x10000000ULL && aout == 0x10000000ULL && fout == 0x10000000ULL);
  assert(ecnt == 0 && gLastAllocCalled == 1);
  printf("PASS test_fast_path\n");
}

static void test_sheng_16g_exact_bank(void) {
  KERNEL k; memset(&k, 0, sizeof(k));
  k.Base = 0xfffffff007004000ULL;
  k.End = k.Base + 0x08940000ULL;
  EFI_MEMORY_DESCRIPTOR m[] = {
    mk_desc(EfiConventionalMemory, 0xBAB00000ULL, 0x0D1C0000ULL),
    mk_desc(EfiConventionalMemory, 0x880000000ULL, 0x39000000ULL),
    mk_desc(EfiConventionalMemory, 0x8C0000000ULL, 0x340000000ULL),
  };
  set_map(m, ARRAY_SIZE(m));

  EXCLUDED_RANGE excl[64]; memset(excl, 0, sizeof(excl));
  EFI_PHYSICAL_ADDRESS addr = 0;
  UINT64 alloc = 0, wout = 0, aout = 0, fout = 0;
  UINTN ecnt = 0;
  UINT64 used_bound = 0x0b200000ULL; /* ~178 MiB */
  EFI_STATUS st = AllocateWindow(&k, 0x340000000ULL, used_bound, excl, 64,
                                 &addr, &alloc, &wout, &aout, &fout, &ecnt);
  assert(st == EFI_SUCCESS);
  assert(addr == 0x8C0004000ULL);
  assert(((k.Base ^ addr) & (BLOCK_SIZE - 1)) == 0);
  assert(wout == 0x340000000ULL);
  assert(aout == 0x33FFFC000ULL); /* 13,958,627,328 bytes == 13.00 GB! */
  assert(aout == 13958627328ULL);
  assert(fout == 0x33FFFC000ULL); /* stops strictly at 0xC00000000! */
  assert(addr + fout == 0xC00000000ULL);
  assert(ecnt == 1);
  assert(excl[0].Base == 0xC00000000ULL && excl[0].Size == 0x4000ULL);
  assert(alloc >= used_bound + (0x340000000ULL / 64));
  printf("PASS test_sheng_16g_exact_bank (pa=0x%llx usable=%llu excluded=[0x%llx+0x%llx])\n",
         (unsigned long long)addr, (unsigned long long)aout,
         (unsigned long long)excl[0].Base, (unsigned long long)excl[0].Size);
}

static void test_sheng_16g_topdown_bootservices(void) {
  KERNEL k; memset(&k, 0, sizeof(k));
  k.Base = 0xfffffff007004000ULL;
  k.End = k.Base + 0x08940000ULL;
  /* Realistic EDK2 top-down allocation: ~204 MiB at top of 13 GiB bank in BsData/BsCode/LoaderCode/LoaderData */
  EFI_MEMORY_DESCRIPTOR m[] = {
    mk_desc(EfiConventionalMemory, 0x8C0000000ULL, 0x333400000ULL),
    mk_desc(EfiBootServicesData,   0xBF3400000ULL, 0x0A000000ULL), /* 160 MiB kernel+addon pool */
    mk_desc(EfiBootServicesCode,   0xBFD400000ULL, 0x01400000ULL), /* 20 MiB DXE drivers */
    mk_desc(EfiLoaderCode,         0xBFE800000ULL, 0x00200000ULL), /* 2 MiB UniXNU.efi */
    mk_desc(EfiLoaderData,         0xBFEA00000ULL, 0x01600000ULL), /* 22 MiB initrd */
  };
  set_map(m, ARRAY_SIZE(m));

  EXCLUDED_RANGE excl[64]; memset(excl, 0, sizeof(excl));
  EFI_PHYSICAL_ADDRESS addr = 0;
  UINT64 alloc = 0, wout = 0, aout = 0, fout = 0;
  UINTN ecnt = 0;
  EFI_STATUS st = AllocateWindow(&k, 0x340000000ULL, 0x0b200000ULL, excl, 64,
                                 &addr, &alloc, &wout, &aout, &fout, &ecnt);
  assert(st == EFI_SUCCESS);
  assert(addr == 0x8C0004000ULL);
  assert(addr + alloc <= 0xBF3400000ULL); /* NEVER clobbers BsData/BsCode/LoaderCode before EBS! */
  assert(wout == 0x340000000ULL);
  assert(aout == 0x33FFFC000ULL);
  assert(fout == 0x33FFFC000ULL);
  assert(ecnt == 1 && excl[0].Base == 0xC00000000ULL && excl[0].Size == 0x4000ULL);
  printf("PASS test_sheng_16g_topdown_bootservices\n");
}

static void test_sheng_16g_midbank_reserved_fdt(void) {
  KERNEL k; memset(&k, 0, sizeof(k));
  k.Base = 0xfffffff007004000ULL;
  k.End = k.Base + 0x08940000ULL;
  /* Mid-bank ABL FDT (256 KiB Reserved at 0x8F0000000, past HeadTotal ~386 MiB) + top BsData */
  EFI_MEMORY_DESCRIPTOR m[] = {
    mk_desc(EfiConventionalMemory, 0x8C0000000ULL, 0x30000000ULL),  /* 768 MiB */
    mk_desc(EfiReservedMemoryType, 0x8F0000000ULL, 0x00040000ULL),  /* 256 KiB ABL FDT */
    mk_desc(EfiConventionalMemory, 0x8F0040000ULL, 0x2FFFC0000ULL), /* 12 GiB - 256 KiB */
    mk_desc(EfiBootServicesData,   0xBF0000000ULL, 0x10000000ULL),  /* 256 MiB top-down pool */
  };
  set_map(m, ARRAY_SIZE(m));

  EXCLUDED_RANGE excl[64]; memset(excl, 0, sizeof(excl));
  EFI_PHYSICAL_ADDRESS addr = 0;
  UINT64 alloc = 0, wout = 0, aout = 0, fout = 0;
  UINTN ecnt = 0;
  UINT64 used_bound = 0x0b200000ULL;
  EFI_STATUS st = AllocateWindow(&k, 0x340000000ULL, used_bound, excl, 64,
                                 &addr, &alloc, &wout, &aout, &fout, &ecnt);
  assert(st == EFI_SUCCESS);
  assert(addr == 0x8C0004000ULL);
  assert(ecnt == 2);
  assert(excl[0].Base == 0x8F0000000ULL && excl[0].Size == 0x40000ULL);
  assert(excl[1].Base == 0xC00000000ULL && excl[1].Size == 0x4000ULL);
  assert(aout == 0x340000000ULL - 0x40000ULL - 0x4000ULL);
  /* Flush must stop strictly BEFORE the reserved FDT so dc civac never touches Reserved memory! */
  assert(addr + fout == 0x8F0000000ULL);
  /* XNU arm_vm_excluded_init invariant: table[0].base >= topOfKernelData + max(span/64, 32 MiB) */
  assert(excl[0].Base >= addr + used_bound + (0x340000000ULL / 64));
  printf("PASS test_sheng_16g_midbank_reserved_fdt\n");
}

static void test_sheng_16g_midbank_fdt_beats_serror_gap(void) {
  KERNEL k; memset(&k, 0, sizeof(k));
  k.Base = 0xfffffff007004000ULL;
  k.End = k.Base + 0x08940000ULL;
  /* Both lower bank (0x880000000 + 912 MiB before 112 MiB SError gap) AND 13 GiB bank with 256 KiB FDT:
   * Pass 3 MUST pick 0x8C0004000 (272 KiB excluded) over 0x880004000 (112 MiB SError gap excluded)! */
  EFI_MEMORY_DESCRIPTOR m[] = {
    mk_desc(EfiConventionalMemory, 0x880000000ULL, 0x39000000ULL),
    mk_desc(EfiConventionalMemory, 0x8C0000000ULL, 0x30000000ULL),
    mk_desc(EfiReservedMemoryType, 0x8F0000000ULL, 0x00040000ULL),
    mk_desc(EfiConventionalMemory, 0x8F0040000ULL, 0x2FFFC0000ULL),
    mk_desc(EfiBootServicesData,   0xBF0000000ULL, 0x10000000ULL),
  };
  set_map(m, ARRAY_SIZE(m));

  EXCLUDED_RANGE excl[64]; memset(excl, 0, sizeof(excl));
  EFI_PHYSICAL_ADDRESS addr = 0;
  UINT64 alloc = 0, wout = 0, aout = 0, fout = 0;
  UINTN ecnt = 0;
  EFI_STATUS st = AllocateWindow(&k, 0x340000000ULL, 0x0b200000ULL, excl, 64,
                                 &addr, &alloc, &wout, &aout, &fout, &ecnt);
  assert(st == EFI_SUCCESS);
  assert(addr == 0x8C0004000ULL);
  assert(ecnt == 2 && excl[0].Base == 0x8F0000000ULL && excl[1].Base == 0xC00000000ULL);
  printf("PASS test_sheng_16g_midbank_fdt_beats_serror_gap\n");
}

static void test_sheng_16g_no_excluded_table_trims_16k(void) {
  KERNEL k; memset(&k, 0, sizeof(k));
  k.Base = 0xfffffff007004000ULL;
  k.End = k.Base + 0x08940000ULL;
  EFI_MEMORY_DESCRIPTOR m[] = {
    mk_desc(EfiConventionalMemory, 0x8C0000000ULL, 0x340000000ULL),
  };
  set_map(m, ARRAY_SIZE(m));

  EFI_PHYSICAL_ADDRESS addr = 0;
  UINT64 alloc = 0, wout = 0, aout = 0, fout = 0;
  UINTN ecnt = 99;
  EFI_STATUS st = AllocateWindow(&k, 0x340000000ULL, 0x0b200000ULL, NULL, 0,
                                 &addr, &alloc, &wout, &aout, &fout, &ecnt);
  assert(st == EFI_SUCCESS);
  assert(addr == 0x8C0004000ULL);
  assert(wout == 0x33FFFC000ULL && aout == 0x33FFFC000ULL && fout == 0x33FFFC000ULL);
  assert(ecnt == 0);
  printf("PASS test_sheng_16g_no_excluded_table_trims_16k\n");
}

static void test_reject_8g_bank_for_13g_adt(void) {
  KERNEL k; memset(&k, 0, sizeof(k));
  k.Base = 0xfffffff007004000ULL;
  k.End = k.Base + 0x08940000ULL;
  /* Only 5 GiB high bank (old 8 GiB FD) -> MUST reject 13 GiB ADT! */
  EFI_MEMORY_DESCRIPTOR m[] = {
    mk_desc(EfiConventionalMemory, 0x880000000ULL, 0x39000000ULL),
    mk_desc(EfiConventionalMemory, 0x8C0000000ULL, 0x140000000ULL),
  };
  set_map(m, ARRAY_SIZE(m));

  EXCLUDED_RANGE excl[64]; memset(excl, 0, sizeof(excl));
  EFI_PHYSICAL_ADDRESS addr = 0;
  UINT64 alloc = 0, wout = 0, aout = 0, fout = 0;
  UINTN ecnt = 0;
  EFI_STATUS st = AllocateWindow(&k, 0x340000000ULL, 0x0b200000ULL, excl, 64,
                                 &addr, &alloc, &wout, &aout, &fout, &ecnt);
  assert(st == EFI_OUT_OF_RESOURCES);
  assert(gLastAllocCalled == 0);
  printf("PASS test_reject_8g_bank_for_13g_adt\n");
}

static void test_reject_reserved_inside_head(void) {
  KERNEL k; memset(&k, 0, sizeof(k));
  k.Base = 0xfffffff007004000ULL;
  k.End = k.Base + 0x08940000ULL;
  /* Reserved carveout at +128 MiB (inside kernel + ARM_VM_EXCLUDED_RESERVE) -> MUST reject! */
  EFI_MEMORY_DESCRIPTOR m[] = {
    mk_desc(EfiConventionalMemory, 0x8C0000000ULL, 0x08000000ULL),
    mk_desc(EfiReservedMemoryType, 0x8C8000000ULL, 0x00100000ULL),
    mk_desc(EfiConventionalMemory, 0x8C8100000ULL, 0x337F00000ULL),
  };
  set_map(m, ARRAY_SIZE(m));

  EXCLUDED_RANGE excl[64]; memset(excl, 0, sizeof(excl));
  EFI_PHYSICAL_ADDRESS addr = 0;
  UINT64 alloc = 0, wout = 0, aout = 0, fout = 0;
  UINTN ecnt = 0;
  EFI_STATUS st = AllocateWindow(&k, 0x340000000ULL, 0x0b200000ULL, excl, 64,
                                 &addr, &alloc, &wout, &aout, &fout, &ecnt);
  assert(st == EFI_OUT_OF_RESOURCES);
  printf("PASS test_reject_reserved_inside_head\n");
}

static void test_misaligned_start_and_overflow_safety(void) {
  KERNEL k; memset(&k, 0, sizeof(k));
  k.Base = 0xfffffff007004000ULL;
  k.End = k.Base + 0x08940000ULL;
  /* Descriptor starts at 0x8C0001000 (4 KiB past 2 MiB boundary) -> AlignCandidate picks 0x8C0004000, NOT 0x8C0204000! */
  EFI_MEMORY_DESCRIPTOR m[] = {
    mk_desc(EfiConventionalMemory, 0xFFFFFFFFFFFF0000ULL, 0x10000ULL), /* overflow edge */
    { EfiConventionalMemory, 0, 0xFFFFFFFFFFFF0000ULL, 0, UINT64_MAX / 4096, 0 }, /* wrap edge */
    mk_desc(EfiConventionalMemory, 0x8C0001000ULL, 0x33FFFF000ULL),
  };
  set_map(m, ARRAY_SIZE(m));

  EXCLUDED_RANGE excl[64]; memset(excl, 0, sizeof(excl));
  EFI_PHYSICAL_ADDRESS addr = 0;
  UINT64 alloc = 0, wout = 0, aout = 0, fout = 0;
  UINTN ecnt = 0;
  EFI_STATUS st = AllocateWindow(&k, 0x340000000ULL, 0x0b200000ULL, excl, 64,
                                 &addr, &alloc, &wout, &aout, &fout, &ecnt);
  assert(st == EFI_SUCCESS);
  assert(addr == 0x8C0004000ULL);
  assert(aout == 0x33FFFC000ULL);
  printf("PASS test_misaligned_start_and_overflow_safety\n");
}

static void test_real_deployed_adt(const char *adt_path) {
  FILE *f = fopen(adt_path, "rb");
  assert(f != NULL);
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  assert(sz > 0);
  fseek(f, 0, SEEK_SET);
  UINT8 *buf = (UINT8 *)malloc((size_t)sz);
  assert(buf != NULL);
  assert(fread(buf, 1, (size_t)sz, f) == (size_t)sz);
  fclose(f);

  UINTN off = 0, ram = MAX_UINTN, tc = MAX_UINTN, addon = MAX_UINTN, pol = MAX_UINTN;
  UINTN excl_off = MAX_UINTN, excl_slots = 0;
  UINT64 wsize = 0;
  BOOLEAN keep = FALSE;
  BOOLEAN ok = AdtNode(buf, (UINTN)sz, &off, 0, 3, &ram, &tc, &addon, &pol, &wsize, &excl_off, &excl_slots, &keep);
  assert(ok == TRUE);
  assert(off == (UINTN)sz);
  assert(wsize == 0x340000000ULL);
  assert(excl_off != MAX_UINTN && excl_slots == 64);
  assert(ram != MAX_UINTN && tc != MAX_UINTN && addon != MAX_UINTN && pol != MAX_UINTN);
  assert(keep == TRUE);
  for (UINTN i = 0; i < excl_slots * 16; i++) {
    assert(buf[excl_off + i] == 0);
  }

  /* Negative: oversized window 0x400200000 must still be refused */
  UINT8 *bad = (UINT8 *)malloc((size_t)sz);
  memcpy(bad, buf, (size_t)sz);
  /* Locate darwinboot-memory-size value (8 bytes = 0x340000000) */
  UINT64 v13 = 0x340000000ULL, vbig = 0x400200000ULL;
  int patched = 0;
  for (long i = 0; i + 8 <= sz; i++) {
    if (memcmp(bad + i, &v13, 8) == 0) {
      memcpy(bad + i, &vbig, 8);
      patched = 1;
      break;
    }
  }
  assert(patched == 1);
  off = 0; ram = tc = addon = pol = excl_off = MAX_UINTN; excl_slots = 0; wsize = 0; keep = FALSE;
  assert(AdtNode(bad, (UINTN)sz, &off, 0, 3, &ram, &tc, &addon, &pol, &wsize, &excl_off, &excl_slots, &keep) == FALSE);

  free(bad);
  free(buf);
  printf("PASS test_real_deployed_adt (%ld B, 13 GiB accepted, 64 excluded slots zeroed, >16 GiB rejected)\n", sz);
}

int main(int argc, char **argv) {
  (void)Unload;
  (void)DarwinBootEntry;
  test_window_size_valid();
  test_fast_path();
  test_sheng_16g_exact_bank();
  test_sheng_16g_topdown_bootservices();
  test_sheng_16g_midbank_reserved_fdt();
  test_sheng_16g_midbank_fdt_beats_serror_gap();
  test_sheng_16g_no_excluded_table_trims_16k();
  test_reject_8g_bank_for_13g_adt();
  test_reject_reserved_inside_head();
  test_misaligned_start_and_overflow_safety();
  if (argc > 1) {
    test_real_deployed_adt(argv[1]);
  }
  printf("ALL DARWINBOOT HOST TESTS PASSED\n");
  return 0;
}
