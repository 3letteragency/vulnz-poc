/*
** Minimal SBN 1.11.0 <sbn_pack.h> compatibility header.
**
** Logic mirrors nasa/SBN @ ea45ea4a075b1e28e0fd3413c63a3ad6ce57aba0
** fsw/src/sbn_pack.h (Pack_t/Unpack_t plus the inline pack/unpack helpers).
** The upstream header is `static inline` code; it is reproduced here so the
** PoC can be built without a full cFE/OSAL/PSP tree.  Wire format is unchanged:
** big-endian packed header fields.
*/
#ifndef _sbn_pack_h_
#define _sbn_pack_h_

#include <stdlib.h>
#include <string.h>

#include "common_types.h"
#include "sbn_interfaces.h" /* cFE_SB_MsgId_t, as cfe.h provides upstream */

#define CFE_MAKE_BIG16(n) ((uint16)((((n) << 8) & 0xFF00) | (((n) >> 8) & 0x00FF)))
#define CFE_MAKE_BIG32(n) ((uint32)((((n) << 24) & 0xFF000000) | \
                                   (((n) <<  8) & 0x00FF0000) | \
                                   (((n) >>  8) & 0x0000FF00) | \
                                   (((n) >> 24) & 0x000000FF)))

typedef struct {
    void  *Buf;
    size_t BufSz, BufUsed;
} Pack_t;

static inline uint32 Pack_Init(Pack_t *PackPtr, void *Buf, size_t BufSz,
                               int ClearFlag)
{
    PackPtr->Buf     = Buf;
    PackPtr->BufSz   = BufSz;
    PackPtr->BufUsed = 0;
    if (ClearFlag)
    {
        memset(Buf, 0, BufSz);
    }
    return 1;
}

static inline uint32 Pack_Data(Pack_t *PackPtr, void *DataBuf, size_t DataBufSz)
{
    if (PackPtr->BufUsed + DataBufSz > PackPtr->BufSz)
    {
        return 0;
    }
    memcpy((uint8 *)PackPtr->Buf + PackPtr->BufUsed, DataBuf, DataBufSz);
    PackPtr->BufUsed += DataBufSz;
    return 1;
}

static inline uint32 Pack_UInt8(Pack_t *PackPtr, uint8 Data)
{
    return Pack_Data(PackPtr, &Data, sizeof(Data));
}

static inline uint32 Pack_UInt16(Pack_t *PackPtr, uint16 Data)
{
    uint16 D = CFE_MAKE_BIG16(Data);
    return Pack_Data(PackPtr, &D, sizeof(D));
}

static inline uint32 Pack_UInt32(Pack_t *PackPtr, uint32 Data)
{
    uint32 D = CFE_MAKE_BIG32(Data);
    return Pack_Data(PackPtr, &D, sizeof(D));
}

static inline uint32 Pack_MsgID(Pack_t *PackPtr, CFE_SB_MsgId_t Data)
{
    CFE_SB_MsgId_t D = (CFE_SB_MsgId_t)CFE_MAKE_BIG16(Data);
    return Pack_Data(PackPtr, &D, sizeof(D));
}

typedef struct {
    void  *Buf;
    size_t Sz, Curr;
} Unpack_t;

static inline void Unpack_Init(Unpack_t *Unpack, void *Buf, size_t Sz)
{
    Unpack->Buf  = Buf;
    Unpack->Sz   = Sz;
    Unpack->Curr = 0;
}

static inline uint32 Unpack_Data(Unpack_t *Unpack, void *DataBuf, size_t Sz)
{
    if (Unpack->Curr + Sz > Unpack->Sz)
    {
        return 0;
    }
    memcpy(DataBuf, (uint8 *)Unpack->Buf + Unpack->Curr, Sz);
    Unpack->Curr += Sz;
    return 1;
}

static inline uint32 Unpack_UInt8(Unpack_t *Unpack, uint8 *DataBuf)
{
    return Unpack_Data(Unpack, DataBuf, sizeof(*DataBuf));
}

static inline uint32 Unpack_UInt16(Unpack_t *Unpack, uint16 *DataBuf)
{
    uint16 D;
    if (!Unpack_Data(Unpack, &D, sizeof(D)))
    {
        return 0;
    }
    *DataBuf = CFE_MAKE_BIG16(D);
    return 1;
}

static inline uint32 Unpack_UInt32(Unpack_t *Unpack, uint32 *DataBuf)
{
    uint32 D;
    if (!Unpack_Data(Unpack, &D, sizeof(D)))
    {
        return 0;
    }
    *DataBuf = CFE_MAKE_BIG32(D);
    return 1;
}

#endif /* _sbn_pack_h_ */
