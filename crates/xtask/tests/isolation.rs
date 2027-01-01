#[test]
fn denial_requires_a_matching_control_permission_error_and_unchanged_state() {
    let a = [1; 32];
    let b = [2; 32];
    for action in ["status", "cancel"] {
        let control = Some(action);
        assert!(accepted(action, control, "PermissionDenied", a, a));
        assert!(!accepted(action, None, "PermissionDenied", a, a));
        assert!(!accepted(action, Some("other"), "PermissionDenied", a, a));
        assert!(!accepted(action, control, "TimedOut", a, a));
        assert!(!accepted(action, control, "PermissionDenied", a, b));
    }
}

// Included by the installed daemon fixture so the same predicate gates live evidence.
pub fn accepted(
    action: &str,
    control: Option<&str>,
    class: &str,
    before: [u8; 32],
    after: [u8; 32],
) -> bool {
    matches!(action, "status" | "cancel")
        && control == Some(action)
        && class == "PermissionDenied"
        && before == after
}
