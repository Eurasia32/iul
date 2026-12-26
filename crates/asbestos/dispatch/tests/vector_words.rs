//! The list of vector instructions says each twice, as the assembler spells it and as
//! the decoder sees it. If the two are different instructions, a guest that asks for
//! one is given the other, so here is the word the assembler made of every spelling.

extern crate iul as _;

use asbestos_vector::{Shape, table};

macro_rules! regions {
    ($($shape:ident $start:ident $end:ident,)*) => {{
        unsafe extern "C" {
            $(static $start: [u8; 0]; static $end: [u8; 0];)*
        }
        [$((Shape::$shape, &raw const $start as usize, &raw const $end as usize),)*]
    }};
}

#[test]
fn a_gadget_has_the_instruction_it_is_looked_up_as() {
    let regions = regions! {
        One vector_one vector_one_end,
        OneKept vector_one_kept vector_one_kept_end,
        Two vector_two vector_two_end,
        TwoKept vector_two_kept vector_two_kept_end,
        Three vector_three vector_three_end,
        ToGeneral vector_to_general vector_to_general_end,
        FromGeneral vector_from_general vector_from_general_end,
        Compare vector_compare vector_compare_end,
        CompareZero vector_compare_zero vector_compare_zero_end,
        ByAmount vector_by_amount vector_by_amount_end,
    };
    let all = table();
    let mut checked = 0;
    for (shape, start, end) in regions {
        let entries: Vec<_> = all.iter().filter(|e| e.shape == shape).collect();
        let size = (end - start) / entries.len();
        assert!(size > 0 && size % 4 == 0, "{shape:?}: unexpected gadget size {size}");
        assert_eq!(size * entries.len(), end - start, "{shape:?}: they are not all of a size");
        for (i, e) in entries.iter().enumerate() {
            // SAFETY: a gadget is code, which is mapped to be read, and this is one of
            // the region's.
            let gadget = unsafe { std::slice::from_raw_parts((start + i * size) as *const u32, size / 4) };
            let word = e.word | shape.registers();
            assert_eq!(gadget.iter().filter(|w| **w == word).count(), 1, "{} is {word:#010x}: {gadget:08x?}", e.text);
            checked += 1;
        }
    }
    assert_eq!(checked, all.len());
}
