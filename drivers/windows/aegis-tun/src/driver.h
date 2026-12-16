/*
 * aegis-tun: AEGIS virtual L3 adapter, NDIS 6.30 miniport.
 *
 * Shared kernel declarations. The ring format and every check on memory
 * shared with user mode live in ring_core.c (no WDK headers, host-tested).
 * See DESIGN.md for the lifecycle and the locking rules summarized here.
 *
 * Locks, outermost first:
 *   g_Aegis.Lock (KMUTEX, PASSIVE)  adapter list, ownership, control device
 *   Adapter->LinkLock (KMUTEX)      link-state decisions and indications
 *   Adapter->DataLock (spin lock)   Adapter->Session for the send path and
 *                                   recv-ring production
 * Nothing that waits is ever called with DataLock held.
 *
 * Lifetimes:
 *   - An adapter lives from MiniportInitializeEx to the end of
 *     MiniportHaltEx. Every session holds one IoRundown reference on its
 *     adapter until the session is destroyed, and halt waits for IoRundown.
 *   - A session is created once per adapter lifetime (IOCTL_CREATE). When it
 *     ends (DELETE, owner handle cleanup, halt) the adapter is not reusable.
 */
#pragma once

#include <ntifs.h>
#include <ndis.h>

#include "ring_core.h"

#define AEGIS_TUN_TAG 'nuTA' /* "ATun" in pool dumps */

#define AEGIS_TUN_NDIS_MAJOR 6
#define AEGIS_TUN_NDIS_MINOR 30
#define AEGIS_TUN_DRIVER_MAJOR 1
#define AEGIS_TUN_DRIVER_MINOR 0

#define AEGIS_TUN_LINK_SPEED 10000000000ULL /* reported only, not enforced */
#define AEGIS_TUN_RX_BATCH 64               /* records per indication */
#define AEGIS_TUN_WORKER_POLL_100NS (-10LL * 1000 * 1000) /* 1 s safety poll */
#define AEGIS_TUN_INSTANCE_ID_CHARS 256
#define AEGIS_TUN_CLOSE_WAIT_100NS (-20LL * 1000 * 1000) /* 2 s, see AegisWaitControlFiles */

#define AEGIS_ETHERTYPE_IPV4 0x0800
#define AEGIS_ETHERTYPE_IPV6 0x86DD

typedef struct _AEGIS_ADAPTER AEGIS_ADAPTER;

typedef struct _AEGIS_SESSION {
    AEGIS_ADAPTER *Adapter;
    atr_create_request Request; /* validated copy of the CREATE input */
    atr_ring Ring;              /* kernel-private view and cursors */

    /* Shared mapping: pagefile-backed section, locked for DISPATCH access. */
    PVOID SectionObject;
    PVOID SystemView; /* MmMapViewInSystemSpace (pageable) */
    PMDL Mdl;
    BOOLEAN PagesLocked;
    PVOID LockedView; /* MmGetSystemAddressForMdlSafe (resident) */
    SIZE_T MappingBytes;

    /* Events. User mode receives handles only through IOCTL_EXCHANGE. */
    PKEVENT RecvEvent; /* kernel -> user, auto-reset, only while RECV_WAITING */
    PKEVENT PeerLost;  /* kernel -> user, manual-reset */
    PKEVENT SendEvent; /* user -> kernel, auto-reset */
    KEVENT StopEvent;  /* kernel only */
    BOOLEAN Exchanged;

    /* Send-ring consumer: one system thread per session. */
    PETHREAD Worker;
    volatile LONG StopRequested;

    /* Receive indications: preallocated, reused (NDIS_RECEIVE_FLAGS_RESOURCES). */
    NDIS_HANDLE NblPool;
    PNET_BUFFER_LIST RxNbl[AEGIS_TUN_RX_BATCH];
    PMDL RxMdl[AEGIS_TUN_RX_BATCH];
    PUCHAR RxBuffer[AEGIS_TUN_RX_BATCH];
} AEGIS_SESSION;

struct _AEGIS_ADAPTER {
    LIST_ENTRY Link; /* g_Aegis.Adapters */
    NDIS_HANDLE MiniportHandle;
    NET_LUID Luid;

    /* PnP identity: "SWD\AEGIS\<guid>" when it could be read. */
    BOOLEAN IdentityKnown;
    WCHAR InstanceId[AEGIS_TUN_INSTANCE_ID_CHARS];
    ULONG InstanceIdUnits;

    /* Under g_Aegis.Lock. */
    BOOLEAN Listed;
    BOOLEAN Halting;
    BOOLEAN SessionUsed;
    PFILE_OBJECT Owner;

    /* Session references and control-plane users of this adapter. */
    EX_RUNDOWN_REF IoRundown;

    /* Data path. */
    KSPIN_LOCK DataLock;
    AEGIS_SESSION *Session; /* under DataLock (and g_Aegis.Lock to change) */
    EX_RUNDOWN_REF TxRundown; /* send handlers vs pause */
    EX_RUNDOWN_REF RxRundown; /* receive indications vs pause */

    /* Under LinkLock. */
    KMUTEX LinkLock;
    BOOLEAN Restarted;
    BOOLEAN HaltStarted;
    BOOLEAN LinkSessionActive;
    BOOLEAN LinkReported;

    /* OID state. */
    ULONG PacketFilter;
    ULONG Lookahead;

    /* Statistics (interlocked). */
    volatile LONG64 TxPackets;
    volatile LONG64 TxBytes;
    volatile LONG64 TxDropped;
    volatile LONG64 RxPackets;
    volatile LONG64 RxBytes;
    volatile LONG64 RxDropped;
};

typedef struct _AEGIS_GLOBALS {
    NDIS_HANDLE MiniportDriver;
    KMUTEX Lock;
    LIST_ENTRY Adapters;
    ULONG AdapterCount;
    NDIS_HANDLE ControlHandle;
    PDEVICE_OBJECT ControlDevice;
    ULONG ControlFiles; /* open file objects, guarded by Lock */
    KEVENT NoControlFiles; /* set while ControlFiles is zero */
} AEGIS_GLOBALS;

extern AEGIS_GLOBALS g_Aegis;

/* driver.c */
DRIVER_INITIALIZE DriverEntry;
_IRQL_requires_max_(APC_LEVEL)
VOID AegisLockGlobal(VOID);
_IRQL_requires_max_(APC_LEVEL)
VOID AegisUnlockGlobal(VOID);
_IRQL_requires_max_(APC_LEVEL)
VOID AegisLinkSet(_In_ AEGIS_ADAPTER *Adapter, _In_ BOOLEAN SessionActive,
                  _In_opt_ const atr_ring *Ring);

/* control.c */
_IRQL_requires_(PASSIVE_LEVEL)
NDIS_STATUS AegisControlAdapterArrived(_In_ AEGIS_ADAPTER *Adapter);
_IRQL_requires_(PASSIVE_LEVEL)
VOID AegisControlAdapterHalting(_In_ AEGIS_ADAPTER *Adapter);

/* datapath.c */
MINIPORT_SEND_NET_BUFFER_LISTS AegisSendNetBufferLists;
MINIPORT_RETURN_NET_BUFFER_LISTS AegisReturnNetBufferLists;
MINIPORT_CANCEL_SEND AegisCancelSend;
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS AegisSessionCreate(_In_ AEGIS_ADAPTER *Adapter,
                            _In_ const atr_create_request *Request,
                            _Outptr_ AEGIS_SESSION **Session);
_IRQL_requires_(PASSIVE_LEVEL)
VOID AegisSessionDestroy(_In_ AEGIS_SESSION *Session);
_IRQL_requires_(PASSIVE_LEVEL)
AEGIS_SESSION *AegisDetachSessionLocked(_In_ AEGIS_ADAPTER *Adapter);
