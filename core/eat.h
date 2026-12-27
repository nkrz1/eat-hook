#pragma once
#include "../stdafx.h"

typedef struct _RTL_PROCESS_MODULE_INFORMATION {
    HANDLE Section;
    PVOID  MappedBase;
    PVOID  ImageBase;
    ULONG  ImageSize;
    ULONG  Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR  FullPathName[ 256 ];
} RTL_PROCESS_MODULE_INFORMATION, *PRTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[ 1 ];
} RTL_PROCESS_MODULES, *PRTL_PROCESS_MODULES;

namespace eat_hook {

    static constexpr int MAX_HOOKS = 32;

    #pragma pack( push, 1 )
    struct jmp_shellcode {
        unsigned char  opcode[ 6 ];
        unsigned long long address;
    };
    #pragma pack( pop )

    struct hook_entry {
        PVOID         module_base;
        unsigned int* eat_slot;
        unsigned int  original_rva;
        UCHAR*        cave;
        bool          installed;
    };

    inline hook_entry g_hooks[ MAX_HOOKS ] = {};

    inline PVOID get_module( const char* name, PULONG out_size = nullptr ) {
        if ( !name ) return nullptr;

        ULONG needed = 0;
        NTSTATUS st = ZwQuerySystemInformation( 11, nullptr, 0, &needed );
        if ( st != STATUS_INFO_LENGTH_MISMATCH || !needed ) return nullptr;

        needed += 0x1000;
        auto* mods = ( PRTL_PROCESS_MODULES )ExAllocatePool2( POOL_FLAG_NON_PAGED, needed, ALLOC_TAG );
        if ( !mods ) return nullptr;

        st = ZwQuerySystemInformation( 11, mods, needed, &needed );
        if ( !NT_SUCCESS( st ) ) {
            ExFreePoolWithTag( mods, ALLOC_TAG );
            return nullptr;
        }

        PVOID found = nullptr;
        for ( ULONG i = 0; i < mods->NumberOfModules; i++ ) {
            auto& m = mods->Modules[ i ];
            PCHAR fn = ( PCHAR )m.FullPathName + m.OffsetToFileName;
            if ( _stricmp( fn, name ) == 0 ) {
                found = m.ImageBase;
                if ( out_size ) *out_size = m.ImageSize;
                break;
            }
        }

        ExFreePoolWithTag( mods, ALLOC_TAG );
        return found;
    }

    inline bool write_bytes( PVOID dst, const void* src, SIZE_T size ) {
        if ( !dst || !src || !size ) return false;
        if ( !MmIsAddressValid( dst ) ) return false;

        // wp bit off with interrupts blocked or the write faults on read-only code
        _disable();
        UINT64 cr0 = __readcr0();
        __writecr0( cr0 & ~( 1ULL << 16 ) );
        RtlCopyMemory( dst, src, size );
        __writecr0( cr0 );
        _enable();
        return true;
    }

    inline unsigned int* find_eat_slot( PVOID base, const char* func_name, bool is_retry = false ) {
        if ( !base || !func_name ) return nullptr;

        auto* dos = ( PIMAGE_DOS_HEADER )base;
        if ( dos->e_magic != IMAGE_DOS_SIGNATURE ) return nullptr;

        auto* nt = ( PIMAGE_NT_HEADERS64 )( ( UCHAR* )base + dos->e_lfanew );
        if ( nt->Signature != IMAGE_NT_SIGNATURE ) return nullptr;

        auto& dir = nt->OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_EXPORT ];
        if ( !dir.VirtualAddress ) return nullptr;

        auto* exp    = ( PIMAGE_EXPORT_DIRECTORY )( ( UCHAR* )base + dir.VirtualAddress );
        auto* names  = ( unsigned int* )( ( UCHAR* )base + exp->AddressOfNames );
        auto* ords   = ( unsigned short* )( ( UCHAR* )base + exp->AddressOfNameOrdinals );
        auto* funcs  = ( unsigned int* )( ( UCHAR* )base + exp->AddressOfFunctions );

        for ( ULONG i = 0; i < exp->NumberOfNames; i++ ) {
            const char* n = ( const char* )( ( UCHAR* )base + names[ i ] );
            if ( _stricmp( n, func_name ) == 0 ) return &funcs[ ords[ i ] ];
        }

        // some exports only exist under the Nt or Zw alias
        if ( !is_retry ) {
            char fallback[ 128 ];
            if ( _strnicmp( func_name, "Nt", 2 ) == 0 || _strnicmp( func_name, "Zw", 2 ) == 0 ) {
                int n = 0;
                for ( ; func_name[ n ] && n < 127; n++ ) fallback[ n ] = func_name[ n ];
                fallback[ n ] = 0;
                fallback[ 1 ] = ( func_name[ 1 ] == 't' ) ? 'w' : 't';
                return find_eat_slot( base, fallback, true );
            }
        }

        return nullptr;
    }

    inline UCHAR* find_cave( PVOID base, const char* section_name, SIZE_T size ) {
        if ( !base || !section_name ) return nullptr;

        auto* dos = ( PIMAGE_DOS_HEADER )base;
        auto* nt  = ( PIMAGE_NT_HEADERS64 )( ( UCHAR* )base + dos->e_lfanew );
        auto* sec = IMAGE_FIRST_SECTION( nt );

        for ( USHORT i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++ ) {
            if ( _strnicmp( ( const char* )sec->Name, section_name, 8 ) != 0 ) continue;

            UCHAR* search_base = ( UCHAR* )base + sec->VirtualAddress;
            for ( int j = ( int )sec->Misc.VirtualSize - ( int )size; j >= 0; j-- ) {
                bool found = true;
                for ( SIZE_T k = 0; k < size; k++ ) {
                    UCHAR val = search_base[ j + k ];
                    if ( val != 0x00 && val != 0xCC ) {
                        found = false;
                        break;
                    }
                }
                if ( found ) return &search_base[ j ];
            }
        }
        return nullptr;
    }

    inline void build_jmp( jmp_shellcode* j, PVOID target ) {
        j->opcode[ 0 ] = 0xFF;
        j->opcode[ 1 ] = 0x25;
        j->opcode[ 2 ] = 0x00;
        j->opcode[ 3 ] = 0x00;
        j->opcode[ 4 ] = 0x00;
        j->opcode[ 5 ] = 0x00;
        j->address    = ( unsigned long long )target;
    }

    inline bool create( const char* module_name, const char* func_name, PVOID handler, PVOID* original = nullptr ) {
        if ( !module_name || !func_name || !handler ) return false;

        int slot_idx = -1;
        for ( int i = 0; i < MAX_HOOKS; i++ ) {
            if ( !g_hooks[ i ].installed ) {
                slot_idx = i;
                break;
            }
        }
        if ( slot_idx == -1 ) return false;

        PVOID base = get_module( module_name );
        if ( !base ) return false;

        unsigned int* eat_slot = find_eat_slot( base, func_name );
        if ( !eat_slot ) return false;

        // a cave in a code section keeps the jump inside the module image
        UCHAR* cave = find_cave( base, ".text", sizeof( jmp_shellcode ) );
        if ( !cave ) cave = find_cave( base, "PAGE", sizeof( jmp_shellcode ) );
        if ( !cave ) return false;

        jmp_shellcode jmp;
        build_jmp( &jmp, handler );
        if ( !write_bytes( cave, &jmp, sizeof( jmp ) ) ) return false;

        unsigned int original_rva = *eat_slot;
        unsigned int new_rva = ( unsigned int )( ( ULONG_PTR )cave - ( ULONG_PTR )base );

        // leave the cave zeroed when the slot write fails or the EAT points at garbage
        if ( !write_bytes( eat_slot, &new_rva, sizeof( unsigned int ) ) ) {
            UCHAR zero[ sizeof( jmp_shellcode ) ] = { 0 };
            write_bytes( cave, zero, sizeof( zero ) );
            return false;
        }

        g_hooks[ slot_idx ].module_base  = base;
        g_hooks[ slot_idx ].eat_slot     = eat_slot;
        g_hooks[ slot_idx ].original_rva = original_rva;
        g_hooks[ slot_idx ].cave         = cave;
        g_hooks[ slot_idx ].installed    = true;

        if ( original ) *original = ( PVOID )( ( ULONG_PTR )base + original_rva );
        return true;
    }

    inline bool remove( PVOID module_base, const char* func_name ) {
        if ( !module_base || !func_name ) return false;

        for ( int i = 0; i < MAX_HOOKS; i++ ) {
            if ( g_hooks[ i ].installed && g_hooks[ i ].module_base == module_base ) {
                unsigned int* slot = find_eat_slot( module_base, func_name );
                if ( !slot || slot != g_hooks[ i ].eat_slot ) continue;

                // put the EAT back first else the stale jump can be called
                write_bytes( g_hooks[ i ].eat_slot, &g_hooks[ i ].original_rva, sizeof( unsigned int ) );
                UCHAR zero[ sizeof( jmp_shellcode ) ] = { 0 };
                write_bytes( g_hooks[ i ].cave, zero, sizeof( zero ) );
                g_hooks[ i ].installed = false;
                return true;
            }
        }
        return false;
    }

    inline void remove_all() {
        for ( int i = 0; i < MAX_HOOKS; i++ ) {
            if ( g_hooks[ i ].installed ) {
                write_bytes( g_hooks[ i ].eat_slot, &g_hooks[ i ].original_rva, sizeof( unsigned int ) );
                UCHAR zero[ sizeof( jmp_shellcode ) ] = { 0 };
                write_bytes( g_hooks[ i ].cave, zero, sizeof( zero ) );
                g_hooks[ i ].installed = false;
            }
        }
    }

}
