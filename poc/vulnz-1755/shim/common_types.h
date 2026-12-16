/*
** Minimal cFE 6.7 <common_types.h> compatibility header for the SBN-Client PoC.
**
** The upstream SBN-Client build links against a full cFE/OSAL/SBN tree
** (see Makefile: CFE_INC, OSAL_INC, PSP_INC, SBN_INC).  The PoC only exercises
** recv_msg() -> ingest_app_message() -> CFE_SBN_Client_ReadBytes(), so this
** header reproduces exactly the cFE primitive types those translation units
** use.  It defines no logic and changes no upstream source file.
*/
#ifndef _common_types_h_
#define _common_types_h_

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

typedef int8_t   int8;
typedef uint8_t  uint8;
typedef int16_t  int16;
typedef uint16_t uint16;
typedef int32_t  int32;
typedef uint32_t uint32;
typedef int64_t  int64;
typedef uint64_t uint64;

typedef bool     boolean;

#ifndef TRUE
#define TRUE  true
#endif
#ifndef FALSE
#define FALSE false
#endif

/* OSAL primitive used by cFE typedefs; same width as cFE 6.7 pc-linux. */
typedef uint32   cpuaddr;

/* OSAL limits used by sbn_client_utils.c (osal/src/os/inc/osapi-os-core.h) */
#define OS_SUCCESS          0
#define OS_MAX_API_NAME     20

#endif /* _common_types_h_ */
