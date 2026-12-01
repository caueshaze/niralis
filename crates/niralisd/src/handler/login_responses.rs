pub(super) fn login_failed() -> NiralisResponse {
    NiralisResponse::LoginFailed {
        message: "login failed".to_owned(),
    }
}

pub(super) fn session_unavailable() -> NiralisResponse {
    NiralisResponse::SessionUnavailable {
        message: "session unavailable".to_owned(),
    }
}
