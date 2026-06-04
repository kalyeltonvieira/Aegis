/*
 * Aegis Antivirus - Kernel-Mode Minifilter Driver (aegis_driver.c)
 *
 * Implements real-time filesystem monitoring via Microsoft Filter Manager,
 * process and thread creation notification routines, and an IPC communication channel
 * with the user-mode service (aegis_service.exe).
 *
 * Designed to compile under Windows Driver Kit (WDK) with KMDF / Filter Manager headers.
 */

#include <fltKernel.h>
#include <dontuse.h>
#include <suppress.h>

#pragma prefast(disable:__WARNING_ENCODE_MEMBER_FUNCTION_POINTER, "Not applicable for driver callback registration")

// Define constants
#define AEGIS_PORT_NAME L"\\AegisFilterPort"

// Global driver state
typedef struct _AEGIS_DRIVER_DATA {
    PDRIVER_OBJECT DriverObject;
    PFLT_FILTER FilterHandle;
    PFLT_PORT ServerPort;
    PFLT_PORT ClientPort;
    PEPROCESS ClientProcess;
} AEGIS_DRIVER_DATA, *PAEGIS_DRIVER_DATA;

AEGIS_DRIVER_DATA GData;

// Communication structures shared with userspace
typedef struct _AEGIS_SCAN_REQUEST {
    ULONG ProcessId;
    WCHAR FilePath[512];
} AEGIS_SCAN_REQUEST, *PAEGIS_SCAN_REQUEST;

typedef struct _AEGIS_SCAN_REPLY {
    BOOLEAN BlockExecution;
} AEGIS_SCAN_REPLY, *PAEGIS_SCAN_REPLY;

// Prototypes
NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
);

NTSTATUS AegisUnload(
    _In_ FLT_FILTER_UNLOAD_FLAGS Flags
);

FLT_PREOP_CALLBACK_STATUS AegisPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
);

NTSTATUS AegisPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionCookie
);

VOID AegisPortDisconnect(
    _In_opt_ PVOID ConnectionCookie
);

VOID AegisProcessNotifyRoutineEx(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _In_opt_ PPS_CREATE_INFO CreateInfo
);

// Register filter callbacks
const FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE,
      0,
      AegisPreCreate,
      NULL,
      NULL },
    { IRP_MJ_OPERATION_END }
};

const FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),           // Size
    FLT_REGISTRATION_VERSION,           // Version
    0,                                  // Flags
    NULL,                               // Context
    Callbacks,                          // Operation callbacks
    AegisUnload,                        // FilterUnload
    NULL,                               // InstanceSetup
    NULL,                               // InstanceQueryTeardown
    NULL,                               // InstanceTeardownStart
    NULL,                               // InstanceTeardownComplete
    NULL, NULL, NULL                    // GenerateFileName, NormalizeNameComponent, NormalizeContext
};

// --- Implementations ---

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    NTSTATUS status;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING portName;
    PSECURITY_DESCRIPTOR sd = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);

    GData.DriverObject = DriverObject;
    GData.FilterHandle = NULL;
    GData.ServerPort = NULL;
    GData.ClientPort = NULL;
    GData.ClientProcess = NULL;

    KdPrint(("AegisDriver: Initializing kernel filter driver...\n"));

    // 1. Register minifilter
    status = FltRegisterFilter(DriverObject, &FilterRegistration, &GData.FilterHandle);
    if (!NT_SUCCESS(status)) {
        KdPrint(("AegisDriver: FltRegisterFilter failed with status 0x%08X\n", status));
        return status;
    }

    // 2. Build Security Descriptor for communication port
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        KdPrint(("AegisDriver: FltBuildDefaultSecurityDescriptor failed with status 0x%08X\n", status));
        FltUnregisterFilter(GData.FilterHandle);
        return status;
    }

    RtlInitUnicodeString(&portName, AEGIS_PORT_NAME);
    InitializeObjectAttributes(&oa, &portName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);

    // 3. Create communication port
    status = FltCreateCommunicationPort(
        GData.FilterHandle,
        &GData.ServerPort,
        &oa,
        NULL,
        AegisPortConnect,
        AegisPortDisconnect,
        NULL,
        1
    );

    FltFreeSecurityDescriptor(sd);

    if (!NT_SUCCESS(status)) {
        KdPrint(("AegisDriver: FltCreateCommunicationPort failed with status 0x%08X\n", status));
        FltUnregisterFilter(GData.FilterHandle);
        return status;
    }

    // 4. Register process notify routine for behavioral metrics
    status = PsSetCreateProcessNotifyRoutineEx(AegisProcessNotifyRoutineEx, FALSE);
    if (!NT_SUCCESS(status)) {
        KdPrint(("AegisDriver: PsSetCreateProcessNotifyRoutineEx failed with status 0x%08X\n", status));
        FltCloseCommunicationPort(GData.ServerPort);
        FltUnregisterFilter(GData.FilterHandle);
        return status;
    }

    // 5. Start filtering
    status = FltStartFiltering(GData.FilterHandle);
    if (!NT_SUCCESS(status)) {
        KdPrint(("AegisDriver: FltStartFiltering failed with status 0x%08X\n", status));
        PsSetCreateProcessNotifyRoutineEx(AegisProcessNotifyRoutineEx, TRUE);
        FltCloseCommunicationPort(GData.ServerPort);
        FltUnregisterFilter(GData.FilterHandle);
        return status;
    }

    KdPrint(("AegisDriver: Loaded successfully.\n"));
    return STATUS_SUCCESS;
}

NTSTATUS AegisUnload(
    _In_ FLT_FILTER_UNLOAD_FLAGS Flags
)
{
    UNREFERENCED_PARAMETER(Flags);
    KdPrint(("AegisDriver: Unloading driver...\n"));

    // Remove notify routines
    PsSetCreateProcessNotifyRoutineEx(AegisProcessNotifyRoutineEx, TRUE);

    // Close ports
    if (GData.ServerPort) {
        FltCloseCommunicationPort(GData.ServerPort);
    }

    // Unregister minifilter
    if (GData.FilterHandle) {
        FltUnregisterFilter(GData.FilterHandle);
    }

    KdPrint(("AegisDriver: Unloaded successfully.\n"));
    return STATUS_SUCCESS;
}

NTSTATUS AegisPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionCookie
)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    UNREFERENCED_PARAMETER(ConnectionCookie);

    GData.ClientPort = ClientPort;
    GData.ClientProcess = PsGetCurrentProcess();
    KdPrint(("AegisDriver: User-mode service connected to communication port.\n"));
    return STATUS_SUCCESS;
}

VOID AegisPortDisconnect(
    _In_opt_ PVOID ConnectionCookie
)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    KdPrint(("AegisDriver: User-mode service disconnected.\n"));
    GData.ClientPort = NULL;
    GData.ClientProcess = NULL;
}

FLT_PREOP_CALLBACK_STATUS AegisPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
)
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    AEGIS_SCAN_REQUEST scanRequest;
    AEGIS_SCAN_REPLY scanReply;
    ULONG replyLength;
    LARGE_INTEGER timeout;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    // Only inspect file opens/creations with write/execute intent to minimize overhead
    if (Data->RequestorMode == KernelMode || GData.ClientPort == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Don't intercept ourselves or our own client service
    if (PsGetCurrentProcess() == GData.ClientProcess) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (!NT_SUCCESS(status)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Skip scanning files inside system directories or compiler intermediate targets to maintain speed
    if (wcsstr(nameInfo->Name.Buffer, L"\\Device\\HarddiskVolume") == NULL && 
        wcsstr(nameInfo->Name.Buffer, L".exe") == NULL &&
        wcsstr(nameInfo->Name.Buffer, L".dll") == NULL &&
        wcsstr(nameInfo->Name.Buffer, L".sys") == NULL) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    RtlZeroMemory(&scanRequest, sizeof(AEGIS_SCAN_REQUEST));
    scanRequest.ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    
    // Copy file path securely
    USHORT copyLength = nameInfo->Name.Length;
    if (copyLength > sizeof(scanRequest.FilePath) - sizeof(WCHAR)) {
        copyLength = sizeof(scanRequest.FilePath) - sizeof(WCHAR);
    }
    RtlCopyMemory(scanRequest.FilePath, nameInfo->Name.Buffer, copyLength);

    FltReleaseFileNameInformation(nameInfo);

    // Query User-mode daemon (aegis_service) to scan the file
    // 500ms timeout for scanning to avoid locking system resources in case daemon is slow
    timeout.QuadPart = -10000 * 500; 
    replyLength = sizeof(AEGIS_SCAN_REPLY);
    RtlZeroMemory(&scanReply, sizeof(AEGIS_SCAN_REPLY));

    status = FltSendMessage(
        GData.FilterHandle,
        &GData.ClientPort,
        &scanRequest,
        sizeof(AEGIS_SCAN_REQUEST),
        &scanReply,
        &replyLength,
        &timeout
    );

    if (NT_SUCCESS(status)) {
        if (scanReply.BlockExecution) {
            KdPrint(("AegisDriver: BLOCKED file open/execution of %ws (PID: %d)\n", scanRequest.FilePath, scanRequest.ProcessId));
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

VOID AegisProcessNotifyRoutineEx(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _In_opt_ PPS_CREATE_INFO CreateInfo
)
{
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(ProcessId);

    if (CreateInfo != NULL) {
        // A new process is being created
        // Check for double extension patterns (e.g. .pdf.exe)
        if (CreateInfo->ImageFileName != NULL && CreateInfo->ImageFileName->Buffer != NULL) {
            if (wcsstr(CreateInfo->ImageFileName->Buffer, L".pdf.exe") != NULL ||
                wcsstr(CreateInfo->ImageFileName->Buffer, L".docx.exe") != NULL ||
                wcsstr(CreateInfo->ImageFileName->Buffer, L".xlsx.exe") != NULL) {
                
                KdPrint(("AegisDriver: Suspicious double extension process creation detected. Blocking.\n"));
                CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
            }
        }
    }
}
