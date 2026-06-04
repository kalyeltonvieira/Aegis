/*
 * Aegis Antivirus - Kernel-Mode Minifilter Driver Header (aegis_driver.h)
 */

#ifndef _AEGIS_DRIVER_H_
#define _AEGIS_DRIVER_H_

#define AEGIS_PORT_NAME L"\\AegisFilterPort"

// Scan request structure sent from driver to userspace service
typedef struct _AEGIS_SCAN_REQUEST {
    ULONG ProcessId;
    WCHAR FilePath[512];
} AEGIS_SCAN_REQUEST, *PAEGIS_SCAN_REQUEST;

// Scan reply returned from userspace service to driver
typedef struct _AEGIS_SCAN_REPLY {
    BOOLEAN BlockExecution;
} AEGIS_SCAN_REPLY, *PAEGIS_SCAN_REPLY;

#endif // _AEGIS_DRIVER_H_
