impl<L, U, D> DaemonHandler<L, U, D>
where
    L: LoginBackend,
    U: UserDirectory,
    D: SessionDirectory,
{
    fn handle_login_with_conversation(
        &self,
        authority: &crate::connection::GreeterConnectionAuthority,
        request_id: u64,
        request: NiralisRequest,
        conversation: Option<Arc<dyn niralis_session::PamConversationTransport>>,
        prepared: Option<niralis_session::AttemptCancelState>,
    ) -> NiralisResponse {
        match request {
            NiralisRequest::Login {
                username,
                password,
                session,
            } => {
                let binding = niralis_session::LoginRequestBinding {
                    connection_id: authority.connection_id().as_str().to_owned(),
                    connection_epoch: authority.connection_epoch(),
                    request_id,
                    seat: authority.seat().as_str().to_owned(),
                };
                let cancel = match prepared.map(Ok).unwrap_or_else(|| transactions::begin(&self.transactions, &binding)) {
                    Ok(cancel) => cancel,
                    Err(_) => return NiralisResponse::Error { message: "duplicate login request".to_owned() },
                };
                if transactions::attempt(&self.transactions, &binding).map(|state| state.identity()) != Some(cancel.identity()) {
                    return NiralisResponse::Error { message: "login attempt identity mismatch".to_owned() };
                }
                let result = login::handle_login_with_binding(
                    self,
                    username,
                    password,
                    session,
                    Some(binding.clone()),
                    conversation,
                );
                let wants_commit = matches!(result, NiralisResponse::LoginOk { .. });
                let committed = transactions::finish_attempt(&self.transactions, &binding, &cancel, wants_commit);
                if wants_commit && !committed {
                    return NiralisResponse::Error {
                        message: "login completion unavailable".to_owned(),
                    };
                }
                result
            }
            other => self.handle(other),
        }
    }

    #[cfg(test)]
    pub(super) fn set_pre_consume_hook(&self, hook: impl FnOnce() + Send + 'static) {
        if let Ok(mut slot) = self.pre_consume_hook.lock() {
            *slot = Some(Box::new(hook));
        }
    }

    #[cfg(test)]
    pub(super) fn take_pre_consume_hook(&self) -> Option<Box<dyn FnOnce() + Send>> {
        self.pre_consume_hook
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
    }

    #[cfg(test)]
    pub(super) fn set_post_consume_hook(&self, hook: impl FnOnce() + Send + 'static) {
        if let Ok(mut slot) = self.post_consume_hook.lock() {
            *slot = Some(Box::new(hook));
        }
    }

    #[cfg(test)]
    pub(super) fn take_post_consume_hook(&self) -> Option<Box<dyn FnOnce() + Send>> {
        self.post_consume_hook
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
    }
}
