/*
** Minimal SBN 1.11.0 <sbn_interfaces.h> compatibility header.
**
** Values copied from the SBN revision that SBN-Client v1.0_cfe_6.7 documents
** as tested (nasa/SBN @ ea45ea4a075b1e28e0fd3413c63a3ad6ce57aba0):
**   fsw/platform_inc/sbn_interfaces.h  (SBN_MsgSz_t, SBN_PACKED_HDR_SZ)
**   fsw/platform_inc/sbn_constants.h   (SBN_NO_MSG .. SBN_PROTO_MSG)
** and from cFE 6.7 (nasa/cFE @ ad2190af9a2b40c9b9d0f3b88f601e931ad4059d)
** for the Software Bus types.  Only the declarations SBN-Client uses are
** present; no upstream source is modified.
*/
#ifndef _sbn_interfaces_h_
#define _sbn_interfaces_h_

#include "common_types.h"

/* ---- cFE 6.7 Software Bus types (cfe_sb.h / ccsds.h) ------------------- */

typedef struct {
    uint8 StreamId[2];
    uint8 Sequence[2];
    uint8 Length[2];
} CCSDS_PriHdr_t;

typedef union {
    CCSDS_PriHdr_t Hdr;
    uint32          Dword;
    uint8           Byte[sizeof(CCSDS_PriHdr_t)];
} CFE_SB_Msg_t;

typedef CFE_SB_Msg_t *CFE_SB_MsgPtr_t;

typedef uint8  CFE_SB_PipeId_t;
typedef uint16 CFE_SB_MsgId_t;      /* !MESSAGE_FORMAT_IS_CCSDS_VER_2 */

typedef struct {
    uint8 Priority;
    uint8 Reliability;
} CFE_SB_Qos_t;

typedef struct {
    uint32 ProcessorId;
    char   AppName[OS_MAX_API_NAME];
} CFE_SB_SenderId_t;

#define CCSDS_RD_SID(phdr)  (((phdr).StreamId[0] << 8) + ((phdr).StreamId[1]))
#define CCSDS_RD_LEN(phdr)  ((((phdr).Length[0] << 8) + (phdr).Length[1]) + 7)

/* ---- cFE 6.7 error codes (cfe_error.h / cfe_evs.h) -------------------- */

#define CFE_SUCCESS             (0)
#define CFE_SB_BAD_ARGUMENT     ((int32)0xca000003)
#define CFE_EVS_ERROR           ((int32)0x00000004)

/* ---- cFE 6.7 mission configuration ------------------------------------ */
/*
** cFE_MISSION_SB_MAX_SB_MSG_SIZE default; cFE 6.7 sample_mission_cfg.h:106
** #define CFE_MISSION_SB_MAX_SB_MSG_SIZE 32768
** sample_mission_cfg.h:706
** #define CFE_SB_MAX_SB_MSG_SIZE CFE_MISSION_SB_MAX_SB_MSG_SIZE
*/
#define CFE_MISSION_SB_MAX_SB_MSG_SIZE   32768
#define CFE_SB_MAX_SB_MSG_SIZE           CFE_MISSION_SB_MAX_SB_MSG_SIZE

/* ---- SBN 1.11 wire protocol ------------------------------------------- */

typedef uint16 SBN_MsgSz_t;
typedef uint8  SBN_MsgType_t;
typedef uint32 SBN_CpuID_t;

/* uint16 MsgSz, uint8 MsgType, uint32 ProcessorID */
#define SBN_PACKED_HDR_SZ (2 + 1 + 4)

#define SBN_NO_MSG          0x00
#define SBN_SUB_MSG         0x01
#define SBN_UNSUB_MSG       0x02
#define SBN_APP_MSG         0x03
#define SBN_PROTO_MSG       0x04

/* SBN 1.11 sbn_constants.h / sbn_platform_cfg.h (send-side subscription
** message layout; used only by SendSubToSbn, which this PoC does not call). */
#define SBN_IDENT                   "$Id$"
#define SBN_IDENT_LEN               48
#define SBN_MAX_SUBS_PER_PEER       256
#define SBN_PACKED_SUB_SZ           (SBN_PACKED_HDR_SZ + 2 + \
                                     sizeof(CFE_SB_MsgId_t) * SBN_MAX_SUBS_PER_PEER)

#endif /* _sbn_interfaces_h_ */
