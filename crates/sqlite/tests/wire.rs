use craft_sqlite::{
    BtreePageHeader, Error, btree_cell_offset, decode_signed_be_int, local_payload_len, page_size_from_raw, parse_btree_page_header, read_varint,
    serial_type_len, usable_page_size,
};

#[test]
fn varints_decode_at_each_width() {
    let cases: &[(&[u8], u64)] = &[
        (&[0x7f], 127),
        (&[0x81, 0], 1 << 7),
        (&[0x81, 0x80, 0], 1 << 14),
        (&[0x81, 0x80, 0x80, 0], 1 << 21),
        (&[0x81, 0x80, 0x80, 0x80, 0], 1 << 28),
        (&[0x81, 0x80, 0x80, 0x80, 0x80, 0], 1 << 35),
        (&[0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0], 1 << 42),
        (&[0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0], 1 << 49),
        (&[0x80, 0xc0, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0], 1 << 56),
    ];
    for &(bytes, expected) in cases {
        assert_eq!(read_varint(bytes), Ok((expected, bytes.len())), "{bytes:x?}");
    }
}

#[test]
fn ninth_byte_keeps_all_bits_and_leaves_trailing_bytes() {
    let bytes = [0xc0, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x42];
    assert_eq!(read_varint(&bytes), Ok((0x8000_0000_0000_0080, 9)));
    assert_eq!(read_varint(&[0xff; 9]), Ok((u64::MAX, 9)));
}

#[test]
fn leading_varint_preserves_following_bytes_and_accepts_padding() {
    assert_eq!(read_varint(&[0, 0xff]), Ok((0, 1)));
    assert_eq!(read_varint(&[0x81, 0, 0xff]), Ok((128, 2)));
    assert_eq!(read_varint(&[0x80, 1, 0xff]), Ok((1, 2)));
}

#[test]
fn varint_refuses_every_incomplete_prefix() {
    let bytes = [0xff; 9];
    for len in 0..bytes.len() {
        assert_eq!(read_varint(&bytes[..len]), Err(Error::TruncatedVarint), "length {len}");
    }
}

#[test]
fn fixed_serial_types_have_exact_widths() {
    for (serial_type, width) in (0..).zip([0, 1, 2, 3, 4, 6, 8, 8, 0, 0]) {
        assert_eq!(serial_type_len(serial_type), Ok(width), "code {serial_type}");
    }
}

#[test]
fn reserved_serial_types_are_refused() {
    for serial_type in [10, 11] {
        assert_eq!(serial_type_len(serial_type), Err(Error::ReservedSerialType(serial_type)));
    }
}

#[test]
fn variable_serial_type_widths_are_portable() {
    for (serial_type, width) in [
        (12, 0),
        (13, 0),
        (14, 1),
        (15, 1),
        (12_012, 6_000),
        (12_013, 6_000),
        (u64::MAX - 1, 9_223_372_036_854_775_801),
        (u64::MAX, 9_223_372_036_854_775_801),
    ] {
        assert_eq!(serial_type_len(serial_type), Ok(width), "code {serial_type}");
    }
}

#[test]
fn page_size_and_usable_validation() {
    assert_eq!(page_size_from_raw(512), Ok(512));
    assert_eq!(page_size_from_raw(4096), Ok(4096));
    assert_eq!(page_size_from_raw(1), Ok(65_536));
    assert_eq!(page_size_from_raw(0), Err(Error::InvalidPageSize(0)));
    assert_eq!(page_size_from_raw(256), Err(Error::InvalidPageSize(256)));
    assert_eq!(page_size_from_raw(1000), Err(Error::InvalidPageSize(1000)));

    assert_eq!(usable_page_size(512, 32), Ok(480));
    assert_eq!(usable_page_size(512, 33), Err(Error::UsablePageSizeTooSmall(479)));
    assert_eq!(usable_page_size(512, 0), Ok(512));
}

#[test]
fn local_payload_len_matches_sqlite_btree_formulas() {
    // Table leaf (usable = 512): X = 477, M = ((500 * 32) / 255) - 23 = 39, span = 508.
    assert_eq!(local_payload_len(512, 477, true), Ok(477));
    assert_eq!(local_payload_len(512, 478, true), Ok(39));
    assert_eq!(local_payload_len(512, 543, true), Ok(39));
    assert_eq!(local_payload_len(512, 600, true), Ok(92));
    // Index B-tree (usable = 512): X = ((500 * 64) / 255) - 23 = 102, M = 39.
    assert_eq!(local_payload_len(512, 102, false), Ok(102));
    assert_eq!(local_payload_len(512, 103, false), Ok(39));
    assert_eq!(local_payload_len(34, 10, true), Err(Error::UsablePageSizeTooSmall(34)));
}

#[test]
fn signed_be_integers_decode_with_sign_extension() {
    assert_eq!(decode_signed_be_int(&[0x7f]), Ok(127));
    assert_eq!(decode_signed_be_int(&[0x80]), Ok(-128));
    assert_eq!(decode_signed_be_int(&[0x80, 0x00, 0x01]), Ok(-8_388_607));
    assert_eq!(decode_signed_be_int(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xfe]), Ok(-2));
    assert_eq!(decode_signed_be_int(&[0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), Ok(i64::MAX));
    assert_eq!(decode_signed_be_int(&[0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]), Ok(i64::MIN));
    assert_eq!(decode_signed_be_int(&[]), Err(Error::InvalidIntegerWidth(0)));
    assert_eq!(decode_signed_be_int(&[0; 9]), Err(Error::InvalidIntegerWidth(9)));
}

#[test]
fn btree_page_header_and_cell_pointer_bounds() {
    let mut page = [0u8; 512];
    page[100] = 0x0d;
    page[103..105].copy_from_slice(&1u16.to_be_bytes());
    page[108..110].copy_from_slice(&400u16.to_be_bytes());

    let hdr = parse_btree_page_header(&page, true).unwrap();
    assert_eq!(hdr, BtreePageHeader { kind: 0x0d, header_offset: 100, cells: 1, pointers_offset: 108, pointers_end: 110 });
    assert_eq!(btree_cell_offset(&page, &hdr, 0), Ok(400));
    assert_eq!(btree_cell_offset(&page, &hdr, 1), Err(Error::CellIndexOutOfBounds { index: 1, cells: 1 }));

    // Pointer inside header/pointer array is rejected.
    page[108..110].copy_from_slice(&109u16.to_be_bytes());
    assert_eq!(btree_cell_offset(&page, &hdr, 0), Err(Error::InvalidCellPointer { offset: 109, min: 110, usable: 512 }));

    // Unsupported page kind is rejected.
    page[0] = 0x01;
    assert_eq!(parse_btree_page_header(&page, false), Err(Error::UnsupportedBtreePageType(0x01)));
}
