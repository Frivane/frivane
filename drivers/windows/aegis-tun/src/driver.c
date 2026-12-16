/*
 * aegis-tun: miniport registration, adapter lifecycle, link state and OIDs.
 * Written for AEGIS from the WDK documentation; no third-party driver code.
 */
#include "driver.h"

/* Instantiates DEVPKEY_Device_InstanceId in this translation unit only. */
#include <initguid.h>
#include <devpkey.h>

AEGIS_GLOBALS g_Aegis;

static MINIPORT_INITIALIZE AegisInitializeEx;
static MINIPORT_HALT AegisHaltEx;
static MINIPORT_UNLOAD AegisUnload;
static MINIPORT_PAUSE AegisPause;
static MINIPORT_RESTART AegisRestart;
static MINIPORT_OID_REQUEST AegisOidRequest;
static MINIPORT_CANCEL_OID_REQUEST AegisCancelOidRequest;
static MINIPORT_DEVICE_PNP_EVENT_NOTIFY AegisDevicePnPEventNotify;
static MINIPORT_SHUTDOWN AegisShutdownEx;

static NDIS_OID g_SupportedOids[] = {
    OID_GEN_SUPPORTED_LIST,
    OID_GEN_MAXIMUM_LOOKAHEAD,
    OID_GEN_CURRENT_LOOKAHEAD,
    OID_GEN_MAXIMUM_FRAME_SIZE,
    OID_GEN_MAXIMUM_TOTAL_SIZE,
    OID_GEN_TRANSMIT_BLOCK_SIZE,
    OID_GEN_RECEIVE_BLOCK_SIZE,
    OID_GEN_TRANSMIT_BUFFER_SPACE,
    OID_GEN_RECEIVE_BUFFER_SPACE,
    OID_GEN_VENDOR_ID,
    OID_GEN_VENDOR_DESCRIPTION,
    OID_GEN_VENDOR_DRIVER_VERSION,
    OID_GEN_DRIVER_VERSION,
    OID_GEN_CURRENT_PACKET_FILTER,
    OID_GEN_XMIT_OK,
    OID_GEN_RCV_OK,
    OID_GEN_STATISTICS,
    OID_GEN_INTERRUPT_MODERATION,
    OID_PNP_QUERY_POWER,
    OID_PNP_SET_POWER,
};

static VOID AegisLinkApplyLocked(_In_ AEGIS_ADAPTER *Adapter);

#define AEGIS_TUN_IOCTL_ACCESS (FILE_READ_DATA | FILE_WRITE_DATA)
C_ASSERT(ATR_IOCTL_CREATE ==
         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, AEGIS_TUN_IOCTL_ACCESS));
C_ASSERT(ATR_IOCTL_DELETE ==
         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, AEGIS_TUN_IOCTL_ACCESS));
C_ASSERT(ATR_IOCTL_EXCHANGE ==
         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, AEGIS_TUN_IOCTL_ACCESS));
C_ASSERT(sizeof(atr_u32) == sizeof(ULONG));
C_ASSERT(sizeof(atr_u64) == sizeof(ULONG64));

_Use_decl_annotations_
VOID AegisLockGlobal(VOID)
{
    /* Resident code that waits: the IRQL check of PAGED_CODE, no more. */
    NT_ASSERT(KeGetCurrentIrql() <= APC_LEVEL);
    (VOID)KeWaitForSingleObject(&g_Aegis.Lock, Executive, KernelMode, FALSE, NULL);
}

_Use_decl_annotations_
VOID AegisUnlockGlobal(VOID)
{
    (VOID)KeReleaseMutex(&g_Aegis.Lock, FALSE);
}

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NDIS_MINIPORT_DRIVER_CHARACTERISTICS chars;
    NDIS_STATUS status;

    KeInitializeMutex(&g_Aegis.Lock, 0);
    InitializeListHead(&g_Aegis.Adapters);
    KeInitializeEvent(&g_Aegis.NoControlFiles, NotificationEvent, TRUE);

    NdisZeroMemory(&chars, sizeof(chars));
    chars.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_DRIVER_CHARACTERISTICS;
    chars.Header.Revision = NDIS_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_2;
    chars.Header.Size = NDIS_SIZEOF_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_2;
    chars.MajorNdisVersion = AEGIS_TUN_NDIS_MAJOR;
    chars.MinorNdisVersion = AEGIS_TUN_NDIS_MINOR;
    chars.MajorDriverVersion = AEGIS_TUN_DRIVER_MAJOR;
    chars.MinorDriverVersion = AEGIS_TUN_DRIVER_MINOR;
    chars.InitializeHandlerEx = AegisInitializeEx;
    chars.HaltHandlerEx = AegisHaltEx;
    chars.UnloadHandler = AegisUnload;
    chars.PauseHandler = AegisPause;
    chars.RestartHandler = AegisRestart;
    chars.OidRequestHandler = AegisOidRequest;
    chars.SendNetBufferListsHandler = AegisSendNetBufferLists;
    chars.ReturnNetBufferListsHandler = AegisReturnNetBufferLists;
    chars.CancelSendHandler = AegisCancelSend;
    chars.DevicePnPEventNotifyHandler = AegisDevicePnPEventNotify;
    chars.ShutdownHandlerEx = AegisShutdownEx;
    chars.CancelOidRequestHandler = AegisCancelOidRequest;

    status = NdisMRegisterMiniportDriver(DriverObject, RegistryPath, NULL, &chars,
                                         &g_Aegis.MiniportDriver);
    return status == NDIS_STATUS_SUCCESS ? STATUS_SUCCESS : (NTSTATUS)status;
}

_Use_decl_annotations_
static VOID AegisUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    /* Every adapter has halted, so the control device is already gone. */
    NT_ASSERT(g_Aegis.ControlHandle == NULL);
    NdisMDeregisterMiniportDriver(g_Aegis.MiniportDriver);
}

/* Reads "SWD\AEGIS\<guid>" so IOCTL_CREATE can bind by adapter name. */
static VOID AegisReadIdentity(_Inout_ AEGIS_ADAPTER *Adapter)
{
    PDEVICE_OBJECT pdo = NULL;
    ULONG required = 0;
    DEVPROPTYPE type = DEVPROP_TYPE_EMPTY;
    NTSTATUS status;

    NdisMGetDeviceProperty(Adapter->MiniportHandle, &pdo, NULL, NULL, NULL, NULL);
    if (pdo == NULL) {
        return;
    }
    status = IoGetDevicePropertyData(pdo, &DEVPKEY_Device_InstanceId, LOCALE_NEUTRAL, 0,
                                     sizeof(Adapter->InstanceId), Adapter->InstanceId,
                                     &required, &type);
    if (NT_SUCCESS(status) && type == DEVPROP_TYPE_STRING && required >= sizeof(WCHAR) &&
        required <= sizeof(Adapter->InstanceId)) {
        Adapter->InstanceIdUnits = required / sizeof(WCHAR);
        Adapter->IdentityKnown = TRUE;
    } else {
        RtlZeroMemory(Adapter->InstanceId, sizeof(Adapter->InstanceId));
    }
}

_Use_decl_annotations_
static NDIS_STATUS AegisInitializeEx(NDIS_HANDLE MiniportAdapterHandle,
                                     NDIS_HANDLE MiniportDriverContext,
                                     PNDIS_MINIPORT_INIT_PARAMETERS MiniportInitParameters)
{
    NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES registration;
    NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES general;
    AEGIS_ADAPTER *adapter;
    NDIS_STATUS status;

    UNREFERENCED_PARAMETER(MiniportDriverContext);

    adapter = (AEGIS_ADAPTER *)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*adapter),
                                               AEGIS_TUN_TAG);
    if (adapter == NULL) {
        return NDIS_STATUS_RESOURCES;
    }
    adapter->MiniportHandle = MiniportAdapterHandle;
    adapter->Luid = MiniportInitParameters->NetLuid;
    adapter->Lookahead = ATR_MAX_MTU;
    InitializeListHead(&adapter->Link);
    KeInitializeSpinLock(&adapter->DataLock);
    KeInitializeMutex(&adapter->LinkLock, 0);
    ExInitializeRundownProtection(&adapter->IoRundown);
    ExInitializeRundownProtection(&adapter->TxRundown);
    ExInitializeRundownProtection(&adapter->RxRundown);
    /* NDIS starts the adapter paused: no sends, no indications until restart. */
    ExWaitForRundownProtectionRelease(&adapter->TxRundown);
    ExWaitForRundownProtectionRelease(&adapter->RxRundown);
    AegisReadIdentity(adapter);

    NdisZeroMemory(&registration, sizeof(registration));
    registration.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES;
    registration.Header.Revision = NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_1;
    registration.Header.Size = NDIS_SIZEOF_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_1;
    registration.MiniportAdapterContext = adapter;
    registration.AttributeFlags =
        NDIS_MINIPORT_ATTRIBUTES_NO_HALT_ON_SUSPEND | NDIS_MINIPORT_ATTRIBUTES_SURPRISE_REMOVE_OK;
    registration.CheckForHangTimeInSeconds = 0;
    registration.InterfaceType = NdisInterfaceInternal;
    status = NdisMSetMiniportAttributes(MiniportAdapterHandle,
                                        (PNDIS_MINIPORT_ADAPTER_ATTRIBUTES)&registration);
    if (status != NDIS_STATUS_SUCCESS) {
        goto fail;
    }

    NdisZeroMemory(&general, sizeof(general));
    general.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES;
    general.Header.Revision = NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_2;
    general.Header.Size = NDIS_SIZEOF_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_2;
    general.MediaType = NdisMediumIP; /* raw IPv4/IPv6, no link-layer header */
    general.PhysicalMediumType = NdisPhysicalMediumUnspecified;
    general.MtuSize = ATR_MAX_MTU; /* the session MTU is enforced per packet */
    general.MaxXmitLinkSpeed = AEGIS_TUN_LINK_SPEED;
    general.MaxRcvLinkSpeed = AEGIS_TUN_LINK_SPEED;
    general.XmitLinkSpeed = NDIS_LINK_SPEED_UNKNOWN;
    general.RcvLinkSpeed = NDIS_LINK_SPEED_UNKNOWN;
    general.MediaConnectState = MediaConnectStateDisconnected;
    general.MediaDuplexState = MediaDuplexStateFull;
    general.LookaheadSize = ATR_MAX_MTU;
    general.MacOptions = NDIS_MAC_OPTION_COPY_LOOKAHEAD_DATA |
                         NDIS_MAC_OPTION_TRANSFERS_NOT_PEND | NDIS_MAC_OPTION_NO_LOOPBACK;
    general.SupportedPacketFilters = NDIS_PACKET_TYPE_DIRECTED | NDIS_PACKET_TYPE_MULTICAST |
                                     NDIS_PACKET_TYPE_ALL_MULTICAST | NDIS_PACKET_TYPE_BROADCAST;
    general.MaxMulticastListSize = 0;
    general.MacAddressLength = 0;
    general.AccessType = NET_IF_ACCESS_POINT_TO_POINT;
    general.DirectionType = NET_IF_DIRECTION_SENDRECEIVE;
    general.ConnectionType = NET_IF_CONNECTION_DEDICATED;
    general.IfType = IF_TYPE_PROP_VIRTUAL;
    general.IfConnectorPresent = FALSE;
    general.SupportedStatistics =
        NDIS_STATISTICS_XMIT_OK_SUPPORTED | NDIS_STATISTICS_RCV_OK_SUPPORTED |
        NDIS_STATISTICS_XMIT_ERROR_SUPPORTED | NDIS_STATISTICS_RCV_ERROR_SUPPORTED |
        NDIS_STATISTICS_DIRECTED_FRAMES_XMIT_SUPPORTED |
        NDIS_STATISTICS_DIRECTED_FRAMES_RCV_SUPPORTED |
        NDIS_STATISTICS_DIRECTED_BYTES_XMIT_SUPPORTED |
        NDIS_STATISTICS_DIRECTED_BYTES_RCV_SUPPORTED | NDIS_STATISTICS_BYTES_XMIT_SUPPORTED |
        NDIS_STATISTICS_BYTES_RCV_SUPPORTED;
    general.SupportedPauseFunctions = NdisPauseFunctionsUnsupported;
    general.AutoNegotiationFlags = 0;
    general.SupportedOidList = g_SupportedOids;
    general.SupportedOidListLength = sizeof(g_SupportedOids);
    status = NdisMSetMiniportAttributes(MiniportAdapterHandle,
                                        (PNDIS_MINIPORT_ADAPTER_ATTRIBUTES)&general);
    if (status != NDIS_STATUS_SUCCESS) {
        goto fail;
    }

    /* Last step: once listed, IOCTL_CREATE may find this adapter. */
    status = AegisControlAdapterArrived(adapter);
    if (status != NDIS_STATUS_SUCCESS) {
        goto fail;
    }
    return NDIS_STATUS_SUCCESS;

fail:
    ExFreePoolWithTag(adapter, AEGIS_TUN_TAG);
    return status;
}

_Use_decl_annotations_
static VOID AegisHaltEx(NDIS_HANDLE MiniportAdapterContext, NDIS_HALT_ACTION HaltAction)
{
    AEGIS_ADAPTER *adapter = (AEGIS_ADAPTER *)MiniportAdapterContext;

    UNREFERENCED_PARAMETER(HaltAction);

    /* No link indication may start after this point. */
    (VOID)KeWaitForSingleObject(&adapter->LinkLock, Executive, KernelMode, FALSE, NULL);
    adapter->HaltStarted = TRUE;
    (VOID)KeReleaseMutex(&adapter->LinkLock, FALSE);

    /*
     * Unlists the adapter, drops its owner, destroys any session, waits for
     * every IoRundown holder (sessions being destroyed elsewhere, IOCTLs in
     * flight) and releases the control device with the last adapter.
     */
    AegisControlAdapterHalting(adapter);
    ExFreePoolWithTag(adapter, AEGIS_TUN_TAG);
}

_Use_decl_annotations_
static NDIS_STATUS AegisPause(NDIS_HANDLE MiniportAdapterContext,
                              PNDIS_MINIPORT_PAUSE_PARAMETERS PauseParameters)
{
    AEGIS_ADAPTER *adapter = (AEGIS_ADAPTER *)MiniportAdapterContext;

    UNREFERENCED_PARAMETER(PauseParameters);
    /*
     * Send handlers complete synchronously and indications use
     * NDIS_RECEIVE_FLAGS_RESOURCES, so once both rundowns drain nothing is
     * outstanding. The waits are bounded by one handler invocation.
     */
    ExWaitForRundownProtectionRelease(&adapter->TxRundown);
    ExWaitForRundownProtectionRelease(&adapter->RxRundown);
    return NDIS_STATUS_SUCCESS;
}

_Use_decl_annotations_
static NDIS_STATUS AegisRestart(NDIS_HANDLE MiniportAdapterContext,
                                PNDIS_MINIPORT_RESTART_PARAMETERS RestartParameters)
{
    AEGIS_ADAPTER *adapter = (AEGIS_ADAPTER *)MiniportAdapterContext;

    UNREFERENCED_PARAMETER(RestartParameters);
    ExReInitializeRundownProtection(&adapter->TxRundown);
    ExReInitializeRundownProtection(&adapter->RxRundown);

    (VOID)KeWaitForSingleObject(&adapter->LinkLock, Executive, KernelMode, FALSE, NULL);
    adapter->Restarted = TRUE;
    AegisLinkApplyLocked(adapter);
    (VOID)KeReleaseMutex(&adapter->LinkLock, FALSE);
    return NDIS_STATUS_SUCCESS;
}

static VOID AegisIndicateLink(_In_ AEGIS_ADAPTER *Adapter, _In_ BOOLEAN Up)
{
    NDIS_LINK_STATE state;
    NDIS_STATUS_INDICATION indication;

    NdisZeroMemory(&state, sizeof(state));
    state.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    state.Header.Revision = NDIS_LINK_STATE_REVISION_1;
    state.Header.Size = NDIS_SIZEOF_LINK_STATE_REVISION_1;
    state.MediaConnectState = Up ? MediaConnectStateConnected : MediaConnectStateDisconnected;
    state.MediaDuplexState = MediaDuplexStateFull;
    state.XmitLinkSpeed = Up ? AEGIS_TUN_LINK_SPEED : NDIS_LINK_SPEED_UNKNOWN;
    state.RcvLinkSpeed = state.XmitLinkSpeed;
    state.PauseFunctions = NdisPauseFunctionsUnsupported;

    NdisZeroMemory(&indication, sizeof(indication));
    indication.Header.Type = NDIS_OBJECT_TYPE_STATUS_INDICATION;
    indication.Header.Revision = NDIS_STATUS_INDICATION_REVISION_1;
    indication.Header.Size = NDIS_SIZEOF_STATUS_INDICATION_REVISION_1;
    indication.SourceHandle = Adapter->MiniportHandle;
    indication.StatusCode = NDIS_STATUS_LINK_STATE;
    indication.StatusBuffer = &state;
    indication.StatusBufferSize = sizeof(state);
    NdisMIndicateStatusEx(Adapter->MiniportHandle, &indication);
}

/*
 * The link is up only while a session is bound, after the first restart and
 * before halt. Called with LinkLock held.
 */
static VOID AegisLinkApplyLocked(_In_ AEGIS_ADAPTER *Adapter)
{
    BOOLEAN want;

    if (Adapter->HaltStarted || !Adapter->Restarted) {
        return;
    }
    want = Adapter->LinkSessionActive;
    if (want != Adapter->LinkReported) {
        AegisIndicateLink(Adapter, want);
        Adapter->LinkReported = want;
    }
}

/*
 * Records whether a usable session is bound and reports the resulting link
 * state. Callers hold an IoRundown reference, so the adapter handle is valid.
 * When `Ring` is given, a faulted ring counts as no session; the check runs
 * under LinkLock, and a worker that faults always calls this afterwards with
 * FALSE, so a link-up decision can never land after the worker's link-down.
 */
_Use_decl_annotations_
VOID AegisLinkSet(AEGIS_ADAPTER *Adapter, BOOLEAN SessionActive, const atr_ring *Ring)
{
    NT_ASSERT(KeGetCurrentIrql() <= APC_LEVEL);
    (VOID)KeWaitForSingleObject(&Adapter->LinkLock, Executive, KernelMode, FALSE, NULL);
    Adapter->LinkSessionActive =
        (BOOLEAN)(SessionActive && (Ring == NULL || !atr_ring_faulted(Ring)));
    AegisLinkApplyLocked(Adapter);
    (VOID)KeReleaseMutex(&Adapter->LinkLock, FALSE);
}

/* ------------------------------------------------------------------ */
/* OIDs. Every query result goes through atr_copy_out (bounded).        */
/* ------------------------------------------------------------------ */

static NDIS_STATUS AegisOidQuery(_In_ AEGIS_ADAPTER *Adapter, _Inout_ PNDIS_OID_REQUEST Request)
{
    static const char vendor[] = "AEGIS";
    ULONG value32 = 0;
    ULONG64 value64 = 0;
    USHORT value16 = 0;
    NDIS_STATISTICS_INFO statistics;
    NDIS_INTERRUPT_MODERATION_PARAMETERS moderation;
    const VOID *source = &value32;
    ULONG sourceLength = sizeof(value32);
    atr_u32 written = 0;
    atr_u32 needed = 0;
    PVOID buffer = Request->DATA.QUERY_INFORMATION.InformationBuffer;
    ULONG bufferLength = Request->DATA.QUERY_INFORMATION.InformationBufferLength;

    switch (Request->DATA.QUERY_INFORMATION.Oid) {
    case OID_GEN_SUPPORTED_LIST:
        source = g_SupportedOids;
        sourceLength = sizeof(g_SupportedOids);
        break;
    case OID_GEN_MAXIMUM_LOOKAHEAD:
    case OID_GEN_MAXIMUM_FRAME_SIZE:
    case OID_GEN_MAXIMUM_TOTAL_SIZE:
    case OID_GEN_TRANSMIT_BLOCK_SIZE:
    case OID_GEN_RECEIVE_BLOCK_SIZE:
        value32 = ATR_MAX_MTU;
        break;
    case OID_GEN_CURRENT_LOOKAHEAD:
        value32 = Adapter->Lookahead;
        break;
    case OID_GEN_TRANSMIT_BUFFER_SPACE:
    case OID_GEN_RECEIVE_BUFFER_SPACE:
        value32 = ATR_DEFAULT_CAPACITY;
        break;
    case OID_GEN_VENDOR_ID:
        value32 = 0x00FFFFFF; /* no IEEE OUI */
        break;
    case OID_GEN_VENDOR_DESCRIPTION:
        source = vendor;
        sourceLength = sizeof(vendor);
        break;
    case OID_GEN_VENDOR_DRIVER_VERSION:
        value32 = ((ULONG)AEGIS_TUN_DRIVER_MAJOR << 16) | AEGIS_TUN_DRIVER_MINOR;
        break;
    case OID_GEN_DRIVER_VERSION:
        value16 = (USHORT)((AEGIS_TUN_NDIS_MAJOR << 8) | AEGIS_TUN_NDIS_MINOR);
        source = &value16;
        sourceLength = sizeof(value16);
        break;
    case OID_GEN_CURRENT_PACKET_FILTER:
        value32 = Adapter->PacketFilter;
        break;
    case OID_GEN_XMIT_OK:
    case OID_GEN_RCV_OK:
        value64 = (ULONG64)(Request->DATA.QUERY_INFORMATION.Oid == OID_GEN_XMIT_OK
                                ? InterlockedCompareExchange64(&Adapter->TxPackets, 0, 0)
                                : InterlockedCompareExchange64(&Adapter->RxPackets, 0, 0));
        if (bufferLength >= sizeof(ULONG64)) {
            source = &value64;
            sourceLength = sizeof(value64);
        } else {
            value32 = (ULONG)value64;
        }
        break;
    case OID_GEN_STATISTICS:
        NdisZeroMemory(&statistics, sizeof(statistics));
        statistics.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
        statistics.Header.Revision = NDIS_STATISTICS_INFO_REVISION_1;
        statistics.Header.Size = NDIS_SIZEOF_STATISTICS_INFO_REVISION_1;
        statistics.SupportedStatistics =
            NDIS_STATISTICS_FLAGS_VALID_DIRECTED_FRAMES_RCV |
            NDIS_STATISTICS_FLAGS_VALID_DIRECTED_FRAMES_XMIT |
            NDIS_STATISTICS_FLAGS_VALID_DIRECTED_BYTES_RCV |
            NDIS_STATISTICS_FLAGS_VALID_DIRECTED_BYTES_XMIT |
            NDIS_STATISTICS_FLAGS_VALID_BYTES_RCV | NDIS_STATISTICS_FLAGS_VALID_BYTES_XMIT |
            NDIS_STATISTICS_FLAGS_VALID_RCV_DISCARDS | NDIS_STATISTICS_FLAGS_VALID_XMIT_DISCARDS;
        statistics.ifHCInUcastPkts = (ULONG64)InterlockedCompareExchange64(&Adapter->RxPackets, 0, 0);
        statistics.ifHCInUcastOctets = (ULONG64)InterlockedCompareExchange64(&Adapter->RxBytes, 0, 0);
        statistics.ifHCInOctets = statistics.ifHCInUcastOctets;
        statistics.ifInDiscards = (ULONG64)InterlockedCompareExchange64(&Adapter->RxDropped, 0, 0);
        statistics.ifHCOutUcastPkts = (ULONG64)InterlockedCompareExchange64(&Adapter->TxPackets, 0, 0);
        statistics.ifHCOutUcastOctets = (ULONG64)InterlockedCompareExchange64(&Adapter->TxBytes, 0, 0);
        statistics.ifHCOutOctets = statistics.ifHCOutUcastOctets;
        statistics.ifOutDiscards = (ULONG64)InterlockedCompareExchange64(&Adapter->TxDropped, 0, 0);
        source = &statistics;
        sourceLength = sizeof(statistics);
        break;
    case OID_GEN_INTERRUPT_MODERATION:
        NdisZeroMemory(&moderation, sizeof(moderation));
        moderation.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
        moderation.Header.Revision = NDIS_INTERRUPT_MODERATION_PARAMETERS_REVISION_1;
        moderation.Header.Size = NDIS_SIZEOF_INTERRUPT_MODERATION_PARAMETERS_REVISION_1;
        moderation.InterruptModeration = NdisInterruptModerationNotSupported;
        source = &moderation;
        sourceLength = sizeof(moderation);
        break;
    case OID_PNP_QUERY_POWER:
        sourceLength = 0;
        break;
    default:
        return NDIS_STATUS_NOT_SUPPORTED;
    }

    if (sourceLength == 0) {
        Request->DATA.QUERY_INFORMATION.BytesWritten = 0;
        return NDIS_STATUS_SUCCESS;
    }
    if (atr_copy_out(buffer, bufferLength, source, sourceLength, &written, &needed) != ATR_OK) {
        Request->DATA.QUERY_INFORMATION.BytesWritten = 0;
        Request->DATA.QUERY_INFORMATION.BytesNeeded = needed;
        return NDIS_STATUS_BUFFER_TOO_SHORT;
    }
    Request->DATA.QUERY_INFORMATION.BytesWritten = written;
    return NDIS_STATUS_SUCCESS;
}

static NDIS_STATUS AegisOidSet(_In_ AEGIS_ADAPTER *Adapter, _Inout_ PNDIS_OID_REQUEST Request)
{
    PVOID buffer = Request->DATA.SET_INFORMATION.InformationBuffer;
    ULONG length = Request->DATA.SET_INFORMATION.InformationBufferLength;
    ULONG value;

    switch (Request->DATA.SET_INFORMATION.Oid) {
    case OID_GEN_CURRENT_PACKET_FILTER:
    case OID_GEN_CURRENT_LOOKAHEAD:
        if (buffer == NULL || length < sizeof(ULONG)) {
            Request->DATA.SET_INFORMATION.BytesNeeded = sizeof(ULONG);
            return NDIS_STATUS_INVALID_LENGTH;
        }
        NdisMoveMemory(&value, buffer, sizeof(value));
        if (Request->DATA.SET_INFORMATION.Oid == OID_GEN_CURRENT_PACKET_FILTER) {
            Adapter->PacketFilter = value;
        } else {
            if (value > ATR_MAX_MTU) {
                return NDIS_STATUS_INVALID_DATA;
            }
            Adapter->Lookahead = value;
        }
        Request->DATA.SET_INFORMATION.BytesRead = sizeof(ULONG);
        return NDIS_STATUS_SUCCESS;
    case OID_PNP_SET_POWER:
        if (buffer == NULL || length < sizeof(NDIS_DEVICE_POWER_STATE)) {
            Request->DATA.SET_INFORMATION.BytesNeeded = sizeof(NDIS_DEVICE_POWER_STATE);
            return NDIS_STATUS_INVALID_LENGTH;
        }
        Request->DATA.SET_INFORMATION.BytesRead = sizeof(NDIS_DEVICE_POWER_STATE);
        return NDIS_STATUS_SUCCESS;
    case OID_GEN_INTERRUPT_MODERATION:
        return NDIS_STATUS_INVALID_DATA;
    default:
        return NDIS_STATUS_NOT_SUPPORTED;
    }
}

_Use_decl_annotations_
static NDIS_STATUS AegisOidRequest(NDIS_HANDLE MiniportAdapterContext, PNDIS_OID_REQUEST OidRequest)
{
    AEGIS_ADAPTER *adapter = (AEGIS_ADAPTER *)MiniportAdapterContext;

    switch (OidRequest->RequestType) {
    case NdisRequestQueryInformation:
    case NdisRequestQueryStatistics:
        return AegisOidQuery(adapter, OidRequest);
    case NdisRequestSetInformation:
        return AegisOidSet(adapter, OidRequest);
    default:
        return NDIS_STATUS_NOT_SUPPORTED;
    }
}

_Use_decl_annotations_
static VOID AegisCancelOidRequest(NDIS_HANDLE MiniportAdapterContext, PVOID RequestId)
{
    /* OID requests complete synchronously; nothing is ever pending. */
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(RequestId);
}

_Use_decl_annotations_
static VOID AegisDevicePnPEventNotify(NDIS_HANDLE MiniportAdapterContext,
                                      PNET_DEVICE_PNP_EVENT NetDevicePnPEvent)
{
    /* Surprise removal is followed by pause and halt, which do the work. */
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(NetDevicePnPEvent);
}

_Use_decl_annotations_
static VOID AegisShutdownEx(NDIS_HANDLE MiniportAdapterContext, NDIS_SHUTDOWN_ACTION ShutdownAction)
{
    /* No hardware to quiesce. */
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(ShutdownAction);
}
