/*
 * aegis-tun data path.
 *
 *   host stack -> MiniportSendNetBufferLists -> recv ring -> user mode
 *   user mode -> send ring -> session worker -> NdisMIndicateReceiveNetBufferLists
 *
 * Shared-memory parsing is done only by ring_core.c. This file moves bytes
 * between NDIS structures and kernel-owned buffers, and manages lifetimes.
 */
#include "driver.h"

static KSTART_ROUTINE AegisSessionWorker;

/* ------------------------------------------------------------------ */
/* Session construction and destruction.                                */
/* ------------------------------------------------------------------ */

static NTSTATUS AegisCreateKernelEvent(_In_ EVENT_TYPE Type, _Outptr_ PKEVENT *Event)
{
    OBJECT_ATTRIBUTES attributes;
    HANDLE handle = NULL;
    NTSTATUS status;

    *Event = NULL;
    InitializeObjectAttributes(&attributes, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwCreateEvent(&handle, EVENT_ALL_ACCESS, &attributes, Type, FALSE);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = ObReferenceObjectByHandle(handle, EVENT_ALL_ACCESS, *ExEventObjectType, KernelMode,
                                       (PVOID *)Event, NULL);
    ZwClose(handle);
    if (!NT_SUCCESS(status)) {
        *Event = NULL;
    }
    return status;
}

/*
 * Pagefile-backed section, mapped into system space and locked so the send
 * path can write it at DISPATCH_LEVEL. User mode maps the same section with
 * MapViewOfFile; the kernel never touches a user-mode address.
 */
static NTSTATUS AegisCreateMapping(_Inout_ AEGIS_SESSION *Session)
{
    OBJECT_ATTRIBUTES attributes;
    LARGE_INTEGER maximum;
    HANDLE section = NULL;
    SIZE_T viewBytes;
    NTSTATUS status;

    Session->MappingBytes = atr_mapping_bytes(Session->Request.capacity);
    maximum.QuadPart = (LONGLONG)Session->MappingBytes;
    InitializeObjectAttributes(&attributes, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwCreateSection(&section, SECTION_MAP_READ | SECTION_MAP_WRITE | SECTION_QUERY,
                             &attributes, &maximum, PAGE_READWRITE, SEC_COMMIT, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = ObReferenceObjectByHandle(section, SECTION_MAP_READ | SECTION_MAP_WRITE, NULL,
                                       KernelMode, &Session->SectionObject, NULL);
    ZwClose(section);
    if (!NT_SUCCESS(status)) {
        Session->SectionObject = NULL;
        return status;
    }

    viewBytes = Session->MappingBytes;
    status = MmMapViewInSystemSpace(Session->SectionObject, &Session->SystemView, &viewBytes);
    if (!NT_SUCCESS(status)) {
        Session->SystemView = NULL;
        return status;
    }
    if (viewBytes < Session->MappingBytes) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    Session->Mdl = IoAllocateMdl(Session->SystemView, (ULONG)Session->MappingBytes, FALSE,
                                 FALSE, NULL);
    if (Session->Mdl == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    __try {
        MmProbeAndLockPages(Session->Mdl, KernelMode, IoWriteAccess);
        Session->PagesLocked = TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    Session->LockedView =
        MmGetSystemAddressForMdlSafe(Session->Mdl, NormalPagePriority | MdlMappingNoExecute);
    if (Session->LockedView == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    /* Zeroes the whole mapping and writes the header from validated values. */
    if (atr_ring_init(&Session->Ring, Session->LockedView, Session->MappingBytes,
                      Session->Request.capacity, Session->Request.mtu) != ATR_OK) {
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS AegisCreateReceiveResources(_Inout_ AEGIS_SESSION *Session)
{
    NET_BUFFER_LIST_POOL_PARAMETERS pool;
    ULONG i;

    NdisZeroMemory(&pool, sizeof(pool));
    pool.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    pool.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    pool.Header.Size = NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    pool.ProtocolId = NDIS_PROTOCOL_ID_DEFAULT;
    pool.fAllocateNetBuffer = TRUE;
    pool.PoolTag = AEGIS_TUN_TAG;
    Session->NblPool = NdisAllocateNetBufferListPool(Session->Adapter->MiniportHandle, &pool);
    if (Session->NblPool == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    for (i = 0; i < AEGIS_TUN_RX_BATCH; ++i) {
        Session->RxBuffer[i] =
            (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, ATR_MAX_MTU, AEGIS_TUN_TAG);
        if (Session->RxBuffer[i] == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        Session->RxMdl[i] =
            NdisAllocateMdl(Session->Adapter->MiniportHandle, Session->RxBuffer[i], ATR_MAX_MTU);
        if (Session->RxMdl[i] == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        Session->RxNbl[i] = NdisAllocateNetBufferAndNetBufferList(
            Session->NblPool, 0, 0, Session->RxMdl[i], 0, ATR_MAX_MTU);
        if (Session->RxNbl[i] == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS AegisStartWorker(_Inout_ AEGIS_SESSION *Session)
{
    OBJECT_ATTRIBUTES attributes;
    HANDLE thread = NULL;
    NTSTATUS status;

    InitializeObjectAttributes(&attributes, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    status = PsCreateSystemThread(&thread, THREAD_ALL_ACCESS, &attributes, NULL, NULL,
                                  AegisSessionWorker, Session);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = ObReferenceObjectByHandle(thread, SYNCHRONIZE, *PsThreadType, KernelMode,
                                       (PVOID *)&Session->Worker, NULL);
    if (!NT_SUCCESS(status)) {
        /* Without the object we cannot join later: stop and join now. */
        InterlockedExchange(&Session->StopRequested, 1);
        (VOID)KeSetEvent(&Session->StopEvent, IO_NO_INCREMENT, FALSE);
        (VOID)ZwWaitForSingleObject(thread, FALSE, NULL);
        Session->Worker = NULL;
    }
    ZwClose(thread);
    return status;
}

/*
 * Frees a session that is no longer reachable from the adapter. Runs at
 * PASSIVE_LEVEL; every partially constructed state is handled. Does not
 * touch the adapter's IoRundown.
 */
static VOID AegisSessionTeardown(_In_ AEGIS_SESSION *Session)
{
    ULONG i;

    if (Session->Worker != NULL) {
        InterlockedExchange(&Session->StopRequested, 1);
        (VOID)KeSetEvent(&Session->StopEvent, IO_NO_INCREMENT, FALSE);
        (VOID)KeWaitForSingleObject(Session->Worker, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(Session->Worker);
        Session->Worker = NULL;
    }
    /* Tell user mode before the kernel lets go of the pages. The ring is
     * only bound once atr_ring_init succeeded (driver review L5). */
    if (Session->Ring.base != NULL) {
        atr_ring_stop(&Session->Ring);
    }
    if (Session->PeerLost != NULL) {
        (VOID)KeSetEvent(Session->PeerLost, IO_NO_INCREMENT, FALSE);
    }
    if (Session->RecvEvent != NULL) {
        (VOID)KeSetEvent(Session->RecvEvent, IO_NO_INCREMENT, FALSE);
    }

    for (i = 0; i < AEGIS_TUN_RX_BATCH; ++i) {
        if (Session->RxNbl[i] != NULL) {
            NdisFreeNetBufferList(Session->RxNbl[i]);
        }
        if (Session->RxMdl[i] != NULL) {
            NdisFreeMdl(Session->RxMdl[i]);
        }
        if (Session->RxBuffer[i] != NULL) {
            ExFreePoolWithTag(Session->RxBuffer[i], AEGIS_TUN_TAG);
        }
    }
    if (Session->NblPool != NULL) {
        NdisFreeNetBufferListPool(Session->NblPool);
    }

    /* MmUnlockPages also releases the MmGetSystemAddressForMdlSafe mapping. */
    if (Session->PagesLocked) {
        MmUnlockPages(Session->Mdl);
    }
    if (Session->Mdl != NULL) {
        IoFreeMdl(Session->Mdl);
    }
    if (Session->SystemView != NULL) {
        (VOID)MmUnmapViewInSystemSpace(Session->SystemView);
    }
    /* User-mode handles keep their own references to these objects. */
    if (Session->SectionObject != NULL) {
        ObDereferenceObject(Session->SectionObject);
    }
    if (Session->RecvEvent != NULL) {
        ObDereferenceObject(Session->RecvEvent);
    }
    if (Session->PeerLost != NULL) {
        ObDereferenceObject(Session->PeerLost);
    }
    if (Session->SendEvent != NULL) {
        ObDereferenceObject(Session->SendEvent);
    }
    ExFreePoolWithTag(Session, AEGIS_TUN_TAG);
}

/* Frees a published session and drops the IoRundown reference it owned. */
_Use_decl_annotations_
VOID AegisSessionDestroy(AEGIS_SESSION *Session)
{
    AEGIS_ADAPTER *adapter = Session->Adapter;

    AegisSessionTeardown(Session);
    /* The session's reference: halt may now finish freeing the adapter. */
    ExReleaseRundownProtection(&adapter->IoRundown);
}

/*
 * The caller holds an IoRundown reference for the session; on success the
 * session owns it and AegisSessionDestroy releases it. On failure the caller
 * keeps it.
 */
_Use_decl_annotations_
NTSTATUS AegisSessionCreate(AEGIS_ADAPTER *Adapter, const atr_create_request *Request,
                            AEGIS_SESSION **Session)
{
    AEGIS_SESSION *session;
    NTSTATUS status;

    *Session = NULL;
    session = (AEGIS_SESSION *)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*session),
                                               AEGIS_TUN_TAG);
    if (session == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    session->Adapter = Adapter;
    session->Request = *Request;
    KeInitializeEvent(&session->StopEvent, NotificationEvent, FALSE);

    status = AegisCreateMapping(session);
    if (NT_SUCCESS(status)) {
        status = AegisCreateKernelEvent(SynchronizationEvent, &session->RecvEvent);
    }
    if (NT_SUCCESS(status)) {
        status = AegisCreateKernelEvent(NotificationEvent, &session->PeerLost);
    }
    if (NT_SUCCESS(status)) {
        status = AegisCreateKernelEvent(SynchronizationEvent, &session->SendEvent);
    }
    if (NT_SUCCESS(status)) {
        status = AegisCreateReceiveResources(session);
    }
    if (NT_SUCCESS(status)) {
        status = AegisStartWorker(session);
    }
    if (!NT_SUCCESS(status)) {
        /* The caller keeps (and later releases) its IoRundown reference. */
        AegisSessionTeardown(session);
        return status;
    }
    *Session = session;
    return STATUS_SUCCESS;
}

/* Called with g_Aegis.Lock held. Stops the send path from using the session. */
_Use_decl_annotations_
AEGIS_SESSION *AegisDetachSessionLocked(AEGIS_ADAPTER *Adapter)
{
    AEGIS_SESSION *session;
    KIRQL irql;

    KeAcquireSpinLock(&Adapter->DataLock, &irql);
    session = Adapter->Session;
    Adapter->Session = NULL;
    KeReleaseSpinLock(&Adapter->DataLock, irql);
    return session;
}

/* ------------------------------------------------------------------ */
/* User mode -> host stack.                                             */
/* ------------------------------------------------------------------ */

/* Fills one preallocated NBL from a kernel copy of the packet. */
static BOOLEAN AegisPrepareIndication(_In_ AEGIS_SESSION *Session, _In_ ULONG Index,
                                      _In_ ULONG Length)
{
    PNET_BUFFER_LIST nbl = Session->RxNbl[Index];
    PNET_BUFFER nb = NET_BUFFER_LIST_FIRST_NB(nbl);
    UCHAR version = (UCHAR)(Session->RxBuffer[Index][0] >> 4);
    USHORT etherType;

    /* The version nibble is read from the kernel copy, never the ring. */
    if (version == 4 && Length >= 20) {
        etherType = AEGIS_ETHERTYPE_IPV4;
    } else if (version == 6 && Length >= 40) {
        etherType = AEGIS_ETHERTYPE_IPV6;
    } else {
        return FALSE;
    }
    /* Reset the whole NET_BUFFER view, whatever the last indication left. */
    NET_BUFFER_FIRST_MDL(nb) = Session->RxMdl[Index];
    NET_BUFFER_CURRENT_MDL(nb) = Session->RxMdl[Index];
    NET_BUFFER_CURRENT_MDL_OFFSET(nb) = 0;
    NET_BUFFER_DATA_OFFSET(nb) = 0;
    NET_BUFFER_DATA_LENGTH(nb) = Length;
    NET_BUFFER_NEXT_NB(nb) = NULL;
    NET_BUFFER_LIST_NEXT_NBL(nbl) = NULL;
    NET_BUFFER_LIST_STATUS(nbl) = NDIS_STATUS_SUCCESS;
    nbl->SourceHandle = Session->Adapter->MiniportHandle;
    NdisClearNblFlag(nbl, NDIS_NBL_FLAGS_IS_IPV4 | NDIS_NBL_FLAGS_IS_IPV6);
    NdisSetNblFlag(nbl, etherType == AEGIS_ETHERTYPE_IPV4 ? NDIS_NBL_FLAGS_IS_IPV4
                                                          : NDIS_NBL_FLAGS_IS_IPV6);
    NET_BUFFER_LIST_INFO(nbl, NetBufferListFrameType) =
        (PVOID)(ULONG_PTR)RtlUshortByteSwap(etherType);
    return TRUE;
}

/* Consumes up to one batch. Returns the number of records consumed. */
static ULONG AegisDrainSendRing(_In_ AEGIS_SESSION *Session)
{
    AEGIS_ADAPTER *adapter = Session->Adapter;
    PNET_BUFFER_LIST head = NULL;
    PNET_BUFFER_LIST *link = &head;
    ULONG ready = 0, consumed = 0, i;
    ULONG64 bytes = 0;

    while (ready < AEGIS_TUN_RX_BATCH && consumed < 4u * AEGIS_TUN_RX_BATCH) {
        atr_u32 length = 0;
        atr_status status =
            atr_send_pop(&Session->Ring, Session->RxBuffer[ready], ATR_MAX_MTU, &length);
        if (status == ATR_REJECTED) {
            /* Unreachable: buffers hold ATR_MAX_MTU. Never spin on it. */
            atr_ring_fault(&Session->Ring);
            break;
        }
        if (status != ATR_OK) {
            break; /* empty, stopped, or the ring has just been faulted */
        }
        ++consumed;
        if (!AegisPrepareIndication(Session, ready, length)) {
            atr_send_count_drop(&Session->Ring);
            InterlockedIncrement64(&adapter->RxDropped);
            continue; /* slot `ready` is reused */
        }
        *link = Session->RxNbl[ready];
        link = &NET_BUFFER_LIST_NEXT_NBL(Session->RxNbl[ready]);
        bytes += length;
        ++ready;
    }

    if (ready != 0) {
        if (ExAcquireRundownProtection(&adapter->RxRundown)) {
            /* PASSIVE_LEVEL; NDIS returns ownership when this call returns. */
            NdisMIndicateReceiveNetBufferLists(adapter->MiniportHandle, head,
                                               NDIS_DEFAULT_PORT_NUMBER, ready,
                                               NDIS_RECEIVE_FLAGS_RESOURCES);
            ExReleaseRundownProtection(&adapter->RxRundown);
            InterlockedAdd64(&adapter->RxPackets, (LONG64)ready);
            InterlockedAdd64(&adapter->RxBytes, (LONG64)bytes);
        } else {
            /* Paused: the adapter may not indicate. Drop, as a TUN would. */
            for (i = 0; i < ready; ++i) {
                atr_send_count_drop(&Session->Ring);
            }
            InterlockedAdd64(&adapter->RxDropped, (LONG64)ready);
        }
    }
    /* User-mode sends never wait for room (a full ring drops), so there is
     * no "space available" signal in this direction. */
    return consumed;
}

_Use_decl_annotations_
static VOID AegisSessionWorker(PVOID Context)
{
    AEGIS_SESSION *session = (AEGIS_SESSION *)Context;
    PVOID objects[2];
    LARGE_INTEGER poll;
    NTSTATUS status;

    objects[0] = &session->StopEvent;
    objects[1] = session->SendEvent;
    poll.QuadPart = AEGIS_TUN_WORKER_POLL_100NS;

    while (InterlockedCompareExchange(&session->StopRequested, 0, 0) == 0) {
        ULONG consumed = AegisDrainSendRing(session);

        if (atr_ring_faulted(&session->Ring)) {
            /*
             * The peer broke the protocol: report it, take the link down
             * (driver review L4; PASSIVE_LEVEL, and the session's IoRundown
             * reference keeps the adapter valid) and stop consuming.
             */
            (VOID)KeSetEvent(session->PeerLost, IO_NO_INCREMENT, FALSE);
            AegisLinkSet(session->Adapter, FALSE, NULL);
            (VOID)KeWaitForSingleObject(&session->StopEvent, Executive, KernelMode, FALSE,
                                        NULL);
            break;
        }
        if (consumed != 0) {
            continue;
        }
        if (atr_send_arm_wait(&session->Ring)) {
            continue; /* a record arrived while arming */
        }
        /* The poll is a safety net only; user mode signals SendEvent. */
        status = KeWaitForMultipleObjects(2, objects, WaitAny, Executive, KernelMode, FALSE,
                                          &poll, NULL);
        atr_send_disarm_wait(&session->Ring);
        if (status == STATUS_WAIT_0) {
            break;
        }
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

/* ------------------------------------------------------------------ */
/* Host stack -> user mode.                                             */
/* ------------------------------------------------------------------ */

/* Copies exactly `Length` bytes of one NET_BUFFER, or returns fewer. */
static atr_u32 AegisGatherNetBuffer(void *Context, atr_u8 *Destination, atr_u32 Length)
{
    PNET_BUFFER nb = (PNET_BUFFER)Context;
    PMDL mdl = NET_BUFFER_CURRENT_MDL(nb);
    ULONG offset = NET_BUFFER_CURRENT_MDL_OFFSET(nb);
    atr_u32 copied = 0;

    if (NET_BUFFER_DATA_LENGTH(nb) < Length) {
        return 0;
    }
    while (mdl != NULL && copied < Length) {
        ULONG mdlBytes = MmGetMdlByteCount(mdl);
        if (offset < mdlBytes) {
            PUCHAR va = (PUCHAR)MmGetSystemAddressForMdlSafe(
                mdl, LowPagePriority | MdlMappingNoExecute);
            ULONG take = mdlBytes - offset;
            if (va == NULL) {
                return copied; /* cancels the record */
            }
            if (take > Length - copied) {
                take = Length - copied;
            }
            RtlCopyMemory(Destination + copied, va + offset, take);
            copied += take;
            offset = 0;
        } else {
            offset -= mdlBytes;
        }
        mdl = mdl->Next;
    }
    return copied;
}

_Use_decl_annotations_
VOID AegisSendNetBufferLists(NDIS_HANDLE MiniportAdapterContext,
                             PNET_BUFFER_LIST NetBufferLists, NDIS_PORT_NUMBER PortNumber,
                             ULONG SendFlags)
{
    AEGIS_ADAPTER *adapter = (AEGIS_ADAPTER *)MiniportAdapterContext;
    BOOLEAN dispatch = NDIS_TEST_SEND_AT_DISPATCH_LEVEL(SendFlags) ? TRUE : FALSE;
    ULONG completeFlags = dispatch ? NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL : 0;
    PNET_BUFFER_LIST nbl;
    AEGIS_SESSION *session;
    BOOLEAN published = FALSE;
    KIRQL irql = DISPATCH_LEVEL;

    UNREFERENCED_PARAMETER(PortNumber);

    if (!ExAcquireRundownProtection(&adapter->TxRundown)) {
        for (nbl = NetBufferLists; nbl != NULL; nbl = NET_BUFFER_LIST_NEXT_NBL(nbl)) {
            NET_BUFFER_LIST_STATUS(nbl) = NDIS_STATUS_PAUSED;
        }
        NdisMSendNetBufferListsComplete(adapter->MiniportHandle, NetBufferLists, completeFlags);
        return;
    }

    if (dispatch) {
        KeAcquireSpinLockAtDpcLevel(&adapter->DataLock);
    } else {
        KeAcquireSpinLock(&adapter->DataLock, &irql);
    }
    session = adapter->Session;
    for (nbl = NetBufferLists; nbl != NULL; nbl = NET_BUFFER_LIST_NEXT_NBL(nbl)) {
        NDIS_STATUS nblStatus = NDIS_STATUS_SUCCESS;
        PNET_BUFFER nb;

        for (nb = NET_BUFFER_LIST_FIRST_NB(nbl); nb != NULL; nb = NET_BUFFER_NEXT_NB(nb)) {
            ULONG length = NET_BUFFER_DATA_LENGTH(nb);
            atr_status status;

            if (session == NULL) {
                nblStatus = NDIS_STATUS_MEDIA_DISCONNECTED;
                InterlockedIncrement64(&adapter->TxDropped);
                continue;
            }
            /* Length, room and the user-owned tail are validated in the core. */
            status = atr_recv_push(&session->Ring, length, AegisGatherNetBuffer, nb);
            if (status == ATR_OK) {
                published = TRUE;
                InterlockedIncrement64(&adapter->TxPackets);
                InterlockedAdd64(&adapter->TxBytes, (LONG64)length);
                continue;
            }
            InterlockedIncrement64(&adapter->TxDropped);
            if (status == ATR_FULL || status == ATR_REJECTED) {
                /* A full ring drops, as a TUN device would. */
                atr_recv_count_drop(&session->Ring);
            } else if (status == ATR_CORRUPT) {
                (VOID)KeSetEvent(session->PeerLost, IO_NO_INCREMENT, FALSE);
                /* Wake the worker: it takes the link down at PASSIVE_LEVEL. */
                (VOID)KeSetEvent(session->SendEvent, IO_NO_INCREMENT, FALSE);
                nblStatus = NDIS_STATUS_FAILURE;
            } else {
                nblStatus = NDIS_STATUS_FAILURE;
            }
        }
        NET_BUFFER_LIST_STATUS(nbl) = nblStatus;
    }
    if (published && atr_recv_wakeup_needed(&session->Ring)) {
        /* Still under DataLock, so the session cannot be destroyed here. */
        (VOID)KeSetEvent(session->RecvEvent, IO_NETWORK_INCREMENT, FALSE);
    }
    if (dispatch) {
        KeReleaseSpinLockFromDpcLevel(&adapter->DataLock);
    } else {
        KeReleaseSpinLock(&adapter->DataLock, irql);
    }

    NdisMSendNetBufferListsComplete(adapter->MiniportHandle, NetBufferLists, completeFlags);
    ExReleaseRundownProtection(&adapter->TxRundown);
}

_Use_decl_annotations_
VOID AegisReturnNetBufferLists(NDIS_HANDLE MiniportAdapterContext,
                               PNET_BUFFER_LIST NetBufferLists, ULONG ReturnFlags)
{
    /*
     * Every indication uses NDIS_RECEIVE_FLAGS_RESOURCES, so NDIS never
     * returns NBLs here. They stay owned by their session.
     */
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(NetBufferLists);
    UNREFERENCED_PARAMETER(ReturnFlags);
}

_Use_decl_annotations_
VOID AegisCancelSend(NDIS_HANDLE MiniportAdapterContext, PVOID CancelId)
{
    /* Sends complete before the handler returns; nothing is queued. */
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(CancelId);
}
