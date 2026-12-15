//! Row "Secrets are redacted": `Debug` and `Display` never show content; wiping zeroes it.

use tpmkit::secret::{Secret, SecretBytes};

#[test]
fn fixed_secret_redacts() {
    let s = Secret::new([0xDE, 0xAD, 0xBE, 0xEF]);
    for text in [format!("{s:?}"), format!("{s}"), format!("{s:#?}")] {
        assert!(text.contains("redacted"), "{text}");
        for leak in ["DE", "de", "222", "173", "190", "239", "0xde"] {
            assert!(!text.contains(leak), "{text} leaks {leak}");
        }
    }
}

#[test]
fn variable_secret_redacts_and_keeps_length_only() {
    let s = SecretBytes::new(b"hunter2".to_vec());
    let text = format!("{s:?} {s}");
    assert!(text.contains("redacted"));
    assert!(!text.contains("hunter2"));
    assert!(!text.contains("104")); // 'h'
    assert_eq!(s.len(), 7);
}

#[test]
fn secret_inside_a_derived_debug_stays_redacted() {
    #[derive(Debug)]
    #[allow(dead_code)]
    struct Holder {
        auth: SecretBytes,
    }
    let h = Holder {
        auth: SecretBytes::new(b"s3cret".to_vec()),
    };
    assert!(!format!("{h:?}").contains("s3cret"));
}

#[test]
fn wipe_zeroes_content() {
    let mut s = Secret::new([1u8; 16]);
    s.wipe();
    assert_eq!(s.expose(), &[0u8; 16]);
    let mut b = SecretBytes::new(vec![5u8; 9]);
    b.wipe();
    assert_eq!(b.expose(), &[0u8; 9]);
}
