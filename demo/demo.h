#pragma once
#include "../stdafx.h"
#include "../core/eat.h"

namespace demo {

    // read only demo: resolves the export and looks for a cave but writes nothing
    inline void initialize() {
        PVOID base = eat_hook::get_module( "ntoskrnl.exe" );
        if ( !base ) {
            DbgPrint( "[eat-hook] ntoskrnl.exe not found\n" );
            return;
        }

        unsigned int* slot = eat_hook::find_eat_slot( base, "ExAllocatePoolWithTag" );
        if ( !slot ) {
            DbgPrint( "[eat-hook] ExAllocatePoolWithTag not found\n" );
            return;
        }

        UCHAR* cave = eat_hook::find_cave( base, ".text", sizeof( eat_hook::jmp_shellcode ) );

        DbgPrint( "[eat-hook] ntoskrnl.exe at %p\n", base );
        DbgPrint( "[eat-hook] ExAllocatePoolWithTag at %p\n", ( UCHAR* )base + *slot );
        DbgPrint( "[eat-hook] cave at %p\n", cave );
    }

    inline void shutdown() {
        eat_hook::remove_all();
    }

}
