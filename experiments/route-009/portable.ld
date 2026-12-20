/* Addresses for the offline loader only. Board startup is out of scope. */
ENTRY(area)
EXTERN(area measure provision reset process_record)
SECTIONS
{
  . = 0x10000;
  .text : { *(.text .text.*) }
  ASSERT(. <= 0x100000, "code overlaps return sentinel")
  . = 0x110000;
  .rodata : { *(.rodata .rodata.* .srodata .srodata.* .ARM.extab*) }
  .ARM.exidx : { *(.ARM.exidx*) }
  ASSERT(. <= 0x180000, "read-only region exceeded")
  . = 0x190000;
  .data : { *(.data .data.* .sdata .sdata.*) }
  .bss : { *(.bss .bss.* .sbss .sbss.* COMMON) }
  ASSERT(. <= 0x1b0000, "data region exceeded")
}
