#pragma once

#include <ntifs.h>
#include <ntddk.h>
#include <intrin.h>
#include <ntimage.h>

#define ALLOC_TAG 'kctE'

extern "C" {
    NTSTATUS DriverEntry( PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath );
    NTSTATUS ZwQuerySystemInformation( ULONG, PVOID, ULONG, PULONG );
}

namespace global {
    namespace helper {
        inline PDRIVER_OBJECT driver_object = nullptr;
    }
}
