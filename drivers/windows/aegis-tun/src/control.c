/*
 * aegis-tun control device: \\.\AegisTun.
 *
 * IOCTL_CREATE binds the caller's file object to one adapter and builds its
 * session; IOCTL_EXCHANGE hands the caller handles to the shared section and
 * events; IOCTL_DELETE or the cleanup of the owning handle (service exit or
 * crash) ends the session and retires the adapter. The device itself is
 * removed by PnP when the service's SwDevice handle closes. Wire formats are
 * parsed by ring_core.c from the METHOD_BUFFERED system buffer.
 */
#include "driver.h"

#define AEGIS_TUN_MAX_ADAPTERS 16

static DRIVER_DISPATCH AegisDispatchCreate;
static DRIVER_DISPATCH AegisDispatchCleanup;
static DRIVER_DISPATCH AegisDispatchClose;
static DRIVER_DISPATCH AegisDispatchDeviceControl;

/* {8918d2cb-d9a5-423e-a515-0644aa7826be}: class of the control device only. */
static const GUID AegisControlClass = {
    0x8918d2cb, 0xd9a5, 0x423e, {0xa5, 0x15, 0x06, 0x44, 0xaa, 0x78, 0x26, 0xbe}};

static UNICODE_STRING g_ControlName = RTL_CONSTANT_STRING(L"\\Device\\AegisTun");
static UNICODE_STRING g_ControlLink = RTL_CONSTANT_STRING(L"\\DosDevices\\AegisTun");
/* LocalSystem and built-in Administrators only; protected DACL. */
static UNICODE_STRING g_ControlSddl = RTL_CONSTANT_STRING(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
static PDRIVER_DISPATCH g_ControlDispatch[IRP_MJ_MAXIMUM_FUNCTION + 1];

/* ------------------------------------------------------------------ */
/* Registration: the device exists while at least one adapter exists.   */
/* ------------------------------------------------------------------ */

static NDIS_STATUS AegisControlRegisterLocked(VOID)
{
    NDIS_DEVICE_OBJECT_ATTRIBUTES attributes;
    NDIS_STATUS status;

    g_ControlDispatch[IRP_MJ_CREATE] = AegisDispatchCreate;
    g_ControlDispatch[IRP_MJ_CLEANUP] = AegisDispatchCleanup;
    g_ControlDispatch[IRP_MJ_CLOSE] = AegisDispatchClose;
    g_ControlDispatch[IRP_MJ_DEVICE_CONTROL] = AegisDispatchDeviceControl;

    NdisZeroMemory(&attributes, sizeof(attributes));
    attributes.Header.Type = NDIS_OBJECT_TYPE_DEVICE_OBJECT_ATTRIBUTES;
    attributes.Header.Revision = NDIS_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    attributes.Header.Size = NDIS_SIZEOF_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    attributes.DeviceName = &g_ControlName;
    attributes.SymbolicName = &g_ControlLink;
    attributes.MajorFunctions = g_ControlDispatch;
    attributes.ExtensionSize = 0;
    attributes.DefaultSDDLString = &g_ControlSddl;
    attributes.DeviceClassGuid = &AegisControlClass;

    status = NdisRegisterDeviceEx(g_Aegis.MiniportDriver, &attributes, &g_Aegis.ControlDevice,
                                  &g_Aegis.ControlHandle);
    if (status != NDIS_STATUS_SUCCESS) {
        g_Aegis.ControlDevice = NULL;
        g_Aegis.ControlHandle = NULL;
        return status;
    }
    /*
     * The I/O manager then applies the device ACL to opens below the device
     * name ("\\.\AegisTun\x") as well. AegisDispatchCreate still refuses
     * such opens as defence in depth.
     */
    g_Aegis.ControlDevice->Characteristics |= FILE_DEVICE_SECURE_OPEN;
    g_Aegis.ControlDevice->Flags &= ~DO_DEVICE_INITIALIZING;
    return NDIS_STATUS_SUCCESS;
}

static VOID AegisControlDeregisterLocked(VOID)
{
    /* Open handles keep the object alive; their IRPs still reach us. */
    if (g_Aegis.ControlHandle != NULL) {
        NdisDeregisterDeviceEx(g_Aegis.ControlHandle);
        g_Aegis.ControlHandle = NULL;
        g_Aegis.ControlDevice = NULL;
    }
}

/*
 * PnP tries to unload the driver once, when the last adapter is removed, and
 * skips it while any device object is left. An open handle keeps the
 * deregistered control device alive, and nobody retries later: the old image
 * would stay loaded until the next adapter comes and goes, also across a
 * package update. So the last halt gives the handles time to close. A dying
 * service may close its device handle before this one, and a live one closes
 * after peer_lost. The wait is bounded: a foreign handle must not block PnP.
 */
static VOID AegisWaitControlFiles(VOID)
{
    LARGE_INTEGER timeout;

    timeout.QuadPart = AEGIS_TUN_CLOSE_WAIT_100NS;
    (VOID)KeWaitForSingleObject(&g_Aegis.NoControlFiles, Executive, KernelMode, FALSE,
                                &timeout);
}

_Use_decl_annotations_
NDIS_STATUS AegisControlAdapterArrived(AEGIS_ADAPTER *Adapter)
{
    NDIS_STATUS status = NDIS_STATUS_SUCCESS;

    AegisLockGlobal();
    if (g_Aegis.AdapterCount == 0) {
        status = AegisControlRegisterLocked();
    }
    if (status == NDIS_STATUS_SUCCESS) {
        g_Aegis.AdapterCount++;
        InsertTailList(&g_Aegis.Adapters, &Adapter->Link);
        Adapter->Listed = TRUE;
    }
    AegisUnlockGlobal();
    return status;
}

_Use_decl_annotations_
VOID AegisControlAdapterHalting(AEGIS_ADAPTER *Adapter)
{
    AEGIS_SESSION *session;
    BOOLEAN last;

    AegisLockGlobal();
    if (Adapter->Listed) {
        RemoveEntryList(&Adapter->Link);
        Adapter->Listed = FALSE;
    }
    Adapter->Halting = TRUE;
    Adapter->Owner = NULL; /* an in-flight IOCTL_CREATE sees this and cancels */
    session = AegisDetachSessionLocked(Adapter);
    AegisUnlockGlobal();

    if (session != NULL) {
        AegisSessionDestroy(session);
    }
    /* Sessions destroyed by other threads and in-flight IOCTLs. */
    ExWaitForRundownProtectionRelease(&Adapter->IoRundown);

    AegisLockGlobal();
    NT_ASSERT(g_Aegis.AdapterCount != 0);
    g_Aegis.AdapterCount--;
    last = g_Aegis.AdapterCount == 0 ? TRUE : FALSE;
    if (last) {
        AegisControlDeregisterLocked(); /* no new opens from here on */
    }
    AegisUnlockGlobal();
    if (last) {
        AegisWaitControlFiles(); /* without Lock: IRP_MJ_CLEANUP takes it */
    }
}

/* ------------------------------------------------------------------ */
/* Ownership.                                                           */
/* ------------------------------------------------------------------ */

static AEGIS_ADAPTER *AegisFindOwnedLocked(_In_ PFILE_OBJECT File)
{
    PLIST_ENTRY entry;

    for (entry = g_Aegis.Adapters.Flink; entry != &g_Aegis.Adapters; entry = entry->Flink) {
        AEGIS_ADAPTER *adapter = CONTAINING_RECORD(entry, AEGIS_ADAPTER, Link);
        if (adapter->Owner == File) {
            return adapter;
        }
    }
    return NULL;
}

/*
 * Ends the session owned by `File` and retires its adapter: link down, no
 * session, and SessionUsed forbids a second one. Used by IOCTL_DELETE, by
 * IRP_MJ_CLEANUP, which the I/O manager sends when the last handle closes
 * (including when the owning process dies), and by IRP_MJ_CLOSE.
 *
 * The device is removed by PnP, not by this driver: with the client's
 * SWDeviceLifetimeHandle, closing the SwDevice handle (the client does it
 * right after DELETE; process exit does it on a crash) makes PnP surprise-
 * remove the device, and NDIS then pauses and halts the adapter. The driver
 * does not call NdisMRemoveMiniport: that DDI is documented for adapters
 * with an unrecoverable failure, and whether it waits for halt and which
 * problem state it leaves for the next SwDeviceCreate are not documented.
 */
static NTSTATUS AegisReleaseOwnedAdapter(_In_ PFILE_OBJECT File)
{
    AEGIS_ADAPTER *adapter;
    AEGIS_SESSION *session = NULL;

    AegisLockGlobal();
    adapter = AegisFindOwnedLocked(File);
    if (adapter != NULL) {
        adapter->Owner = NULL;
        session = AegisDetachSessionLocked(adapter);
        if (session != NULL) {
            /* The detached session still holds an IoRundown reference. */
            AegisLinkSet(adapter, FALSE, NULL);
        }
    }
    AegisUnlockGlobal();

    if (adapter == NULL) {
        return STATUS_NOT_FOUND;
    }
    /* After this, nothing here touches the adapter again. */
    if (session != NULL) {
        AegisSessionDestroy(session);
    }
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* IOCTLs.                                                              */
/* ------------------------------------------------------------------ */

static NTSTATUS AegisIoctlCreate(_In_ PFILE_OBJECT File, _Inout_opt_ PVOID Buffer,
                                 _In_ ULONG InputLength, _In_ ULONG OutputLength,
                                 _Out_ PULONG_PTR Information)
{
    atr_create_request request;
    char guid[ATR_GUID_TEXT_CHARS + 1];
    atr_candidate candidates[AEGIS_TUN_MAX_ADAPTERS];
    AEGIS_ADAPTER *listed[AEGIS_TUN_MAX_ADAPTERS] = {NULL};
    AEGIS_ADAPTER *adapter = NULL;
    AEGIS_SESSION *session = NULL;
    UCHAR response[ATR_CREATE_RESPONSE_BYTES];
    ULONG64 luid = 0;
    PLIST_ENTRY entry;
    size_t count = 0;
    int selected;
    NTSTATUS status;
    KIRQL irql;

    *Information = 0;
    if (Buffer == NULL || OutputLength < sizeof(response)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    /* The input is copied into `request` before the buffer is reused. */
    if (atr_parse_create_request(Buffer, InputLength, &request) != ATR_OK ||
        atr_adapter_instance_id(request.name, request.name_units, guid) != ATR_OK) {
        return STATUS_INVALID_PARAMETER;
    }

    AegisLockGlobal();
    if (AegisFindOwnedLocked(File) != NULL) {
        status = STATUS_DEVICE_BUSY; /* one adapter per handle */
        goto unlock;
    }
    for (entry = g_Aegis.Adapters.Flink; entry != &g_Aegis.Adapters; entry = entry->Flink) {
        AEGIS_ADAPTER *candidate = CONTAINING_RECORD(entry, AEGIS_ADAPTER, Link);
        if (count == AEGIS_TUN_MAX_ADAPTERS) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto unlock;
        }
        listed[count] = candidate;
        candidates[count].identity_known = candidate->IdentityKnown ? 1 : 0;
        candidates[count].identity_matches =
            candidate->IdentityKnown &&
            atr_instance_id_matches(candidate->InstanceId, candidate->InstanceIdUnits, guid);
        candidates[count].available =
            !candidate->Halting && !candidate->SessionUsed && candidate->Owner == NULL;
        ++count;
    }
    selected = atr_select_adapter(candidates, count);
    if (selected < 0) {
        status = selected == ATR_SELECT_BUSY        ? STATUS_DEVICE_BUSY
                 : selected == ATR_SELECT_AMBIGUOUS ? STATUS_OBJECT_NAME_COLLISION
                                                    : STATUS_OBJECT_NAME_NOT_FOUND;
        goto unlock;
    }
    adapter = listed[selected];
    if (adapter == NULL) { /* an index outside the collected candidates */
        status = STATUS_OBJECT_NAME_NOT_FOUND;
        goto unlock;
    }
    /* This reference becomes the session's on success. */
    if (!ExAcquireRundownProtection(&adapter->IoRundown)) {
        status = STATUS_DEVICE_REMOVED;
        goto unlock;
    }
    adapter->Owner = File;
    adapter->SessionUsed = TRUE;
    AegisUnlockGlobal();

    status = AegisSessionCreate(adapter, &request, &session);

    AegisLockGlobal();
    if (NT_SUCCESS(status) && (adapter->Owner != File || adapter->Halting)) {
        /* The owning handle was cleaned up or the adapter began to halt. */
        status = STATUS_CANCELLED;
    }
    if (NT_SUCCESS(status)) {
        KeAcquireSpinLock(&adapter->DataLock, &irql);
        adapter->Session = session;
        KeReleaseSpinLock(&adapter->DataLock, irql);
        /* The session's IoRundown reference keeps the adapter valid here. */
        AegisLinkSet(adapter, TRUE, &session->Ring);
        luid = adapter->Luid.Value;
    } else if (adapter->Owner == File) {
        adapter->Owner = NULL;
    }
    AegisUnlockGlobal();

    if (!NT_SUCCESS(status)) {
        if (session != NULL) {
            AegisSessionDestroy(session); /* releases the reference */
        } else {
            ExReleaseRundownProtection(&adapter->IoRundown);
        }
        return status;
    }
    atr_encode_create_response(response, request.mtu, request.capacity, luid);
    RtlCopyMemory(Buffer, response, sizeof(response));
    *Information = sizeof(response);
    return STATUS_SUCCESS;

unlock:
    AegisUnlockGlobal();
    return status;
}

/*
 * The EXCHANGE handles live in the caller's handle table (no
 * OBJ_KERNEL_HANDLE), so they are closed as user-mode handles. ZwClose would
 * treat them as kernel-mode references, which Driver Verifier reports.
 */
static VOID AegisCloseUserHandle(_Inout_ HANDLE *Handle)
{
    if (*Handle != NULL) {
        (VOID)ObCloseHandle(*Handle, UserMode);
        *Handle = NULL;
    }
}

static NTSTATUS AegisIoctlExchange(_In_ PIRP Irp, _In_ PFILE_OBJECT File,
                                   _Inout_opt_ PVOID Buffer, _In_ ULONG InputLength,
                                   _In_ ULONG OutputLength, _Out_ PULONG_PTR Information)
{
    atr_create_request request;
    UCHAR response[ATR_EXCHANGE_RESPONSE_BYTES];
    HANDLE section = NULL, recvEvent = NULL, peerLost = NULL, sendEvent = NULL;
    AEGIS_ADAPTER *adapter;
    AEGIS_SESSION *session;
    NTSTATUS status;

    *Information = 0;
    /* Handles are created in the current process: it must be the caller. */
    if (Irp->RequestorMode != UserMode || IoGetRequestorProcess(Irp) != PsGetCurrentProcess()) {
        return STATUS_ACCESS_DENIED;
    }
    if (Buffer == NULL || OutputLength < sizeof(response)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (atr_parse_create_request(Buffer, InputLength, &request) != ATR_OK) {
        return STATUS_INVALID_PARAMETER;
    }

    /* Held throughout, so the session cannot be detached and destroyed. */
    AegisLockGlobal();
    adapter = AegisFindOwnedLocked(File);
    session = adapter != NULL ? adapter->Session : NULL;
    if (session == NULL || session->Exchanged) {
        status = STATUS_INVALID_DEVICE_STATE;
    } else if (!atr_same_name(&request, &session->Request) ||
               request.mtu != session->Request.mtu ||
               request.capacity != session->Request.capacity) {
        status = STATUS_INVALID_PARAMETER;
    } else {
        /*
         * KernelMode with no OBJ_KERNEL_HANDLE: a handle in the caller's own
         * table with exactly the access listed. The narrow rights guard
         * against mistakes, not against the caller: the events are unnamed
         * and have no security descriptor, so the caller (an administrator
         * or SYSTEM) could duplicate a handle with more access.
         */
        status = ObOpenObjectByPointer(session->SectionObject, 0, NULL,
                                       SECTION_MAP_READ | SECTION_MAP_WRITE, NULL, KernelMode,
                                       &section);
        if (NT_SUCCESS(status)) {
            status = ObOpenObjectByPointer(session->RecvEvent, 0, NULL, SYNCHRONIZE,
                                           *ExEventObjectType, KernelMode, &recvEvent);
        }
        if (NT_SUCCESS(status)) {
            status = ObOpenObjectByPointer(session->PeerLost, 0, NULL, SYNCHRONIZE,
                                           *ExEventObjectType, KernelMode, &peerLost);
        }
        if (NT_SUCCESS(status)) {
            status = ObOpenObjectByPointer(session->SendEvent, 0, NULL,
                                           SYNCHRONIZE | EVENT_MODIFY_STATE, *ExEventObjectType,
                                           KernelMode, &sendEvent);
        }
        if (NT_SUCCESS(status)) {
            session->Exchanged = TRUE;
            atr_encode_exchange_response(response, session->Request.mtu,
                                         session->Request.capacity, (atr_u64)(ULONG_PTR)section,
                                         (atr_u64)(ULONG_PTR)recvEvent,
                                         (atr_u64)(ULONG_PTR)peerLost,
                                         (atr_u64)(ULONG_PTR)sendEvent);
        }
    }
    AegisUnlockGlobal();

    if (!NT_SUCCESS(status)) {
        AegisCloseUserHandle(&section);
        AegisCloseUserHandle(&recvEvent);
        AegisCloseUserHandle(&peerLost);
        AegisCloseUserHandle(&sendEvent);
        return status;
    }
    RtlCopyMemory(Buffer, response, sizeof(response));
    *Information = sizeof(response);
    return STATUS_SUCCESS;
}

static NTSTATUS AegisIoctlDelete(_In_ PFILE_OBJECT File, _In_opt_ PVOID Buffer,
                                 _In_ ULONG InputLength)
{
    atr_create_request request;

    if (atr_parse_create_request(Buffer, InputLength, &request) != ATR_OK) {
        return STATUS_INVALID_PARAMETER;
    }
    return AegisReleaseOwnedAdapter(File);
}

/* ------------------------------------------------------------------ */
/* IRP dispatch.                                                        */
/* ------------------------------------------------------------------ */

static NTSTATUS AegisCompleteIrp(_In_ PIRP Irp, _In_ NTSTATUS Status, _In_ ULONG_PTR Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

_Use_decl_annotations_
static NTSTATUS AegisDispatchCreate(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PFILE_OBJECT file = IoGetCurrentIrpStackLocation(Irp)->FileObject;

    UNREFERENCED_PARAMETER(DeviceObject);
    /*
     * Defence in depth beside FILE_DEVICE_SECURE_OPEN: only the device
     * itself may be opened, never a name below it ("\\.\AegisTun\x") or a
     * relative open.
     */
    if (file == NULL || file->FileName.Length != 0 || file->RelatedFileObject != NULL) {
        return AegisCompleteIrp(Irp, STATUS_ACCESS_DENIED, 0);
    }
    AegisLockGlobal();
    if (g_Aegis.ControlFiles++ == 0) {
        KeClearEvent(&g_Aegis.NoControlFiles);
    }
    AegisUnlockGlobal();
    return AegisCompleteIrp(Irp, STATUS_SUCCESS, 0);
}

_Use_decl_annotations_
static NTSTATUS AegisDispatchCleanup(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PFILE_OBJECT file = IoGetCurrentIrpStackLocation(Irp)->FileObject;

    UNREFERENCED_PARAMETER(DeviceObject);
    if (file != NULL) {
        (VOID)AegisReleaseOwnedAdapter(file);
    }
    return AegisCompleteIrp(Irp, STATUS_SUCCESS, 0);
}

_Use_decl_annotations_
static NTSTATUS AegisDispatchClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PFILE_OBJECT file = IoGetCurrentIrpStackLocation(Irp)->FileObject;

    UNREFERENCED_PARAMETER(DeviceObject);
    /*
     * IRP_MJ_CLOSE arrives after every IRP on the file object has finished.
     * With an overlapped handle, an IOCTL_CREATE can bind the adapter after
     * IRP_MJ_CLEANUP has already run; releasing again here (idempotent)
     * means no adapter outlives its file object.
     */
    if (file != NULL) {
        (VOID)AegisReleaseOwnedAdapter(file);
    }
    AegisLockGlobal();
    NT_ASSERT(g_Aegis.ControlFiles != 0);
    if (--g_Aegis.ControlFiles == 0) {
        (VOID)KeSetEvent(&g_Aegis.NoControlFiles, IO_NO_INCREMENT, FALSE);
    }
    AegisUnlockGlobal();
    return AegisCompleteIrp(Irp, STATUS_SUCCESS, 0);
}

_Use_decl_annotations_
static NTSTATUS AegisDispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG inputLength = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outputLength = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buffer = Irp->AssociatedIrp.SystemBuffer;
    ULONG_PTR information = 0;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(DeviceObject);
    if (stack->FileObject == NULL) {
        return AegisCompleteIrp(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
    switch (code) {
    case ATR_IOCTL_CREATE:
        status = AegisIoctlCreate(stack->FileObject, buffer, inputLength, outputLength,
                                  &information);
        break;
    case ATR_IOCTL_EXCHANGE:
        status = AegisIoctlExchange(Irp, stack->FileObject, buffer, inputLength, outputLength,
                                    &information);
        break;
    case ATR_IOCTL_DELETE:
        status = AegisIoctlDelete(stack->FileObject, buffer, inputLength);
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }
    return AegisCompleteIrp(Irp, status, NT_SUCCESS(status) ? information : 0);
}
