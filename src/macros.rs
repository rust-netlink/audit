// SPDX-License-Identifier: MIT

/// Unwrap an expected audit inner message from a response stream item.
///
/// The item must be a `Result` like the items yielded by
/// [`Handle::request`](crate::Handle::request). Netlink errors and failed
/// dumps are returned as [`Error::NetlinkError`] and
/// [`Error::NetlinkDumpError`].
#[macro_export]
macro_rules! try_audit {
    ($msg: expr, $message_type:path) => {{
        $crate::try_audit!($msg, $message_type(msg) => msg)
    }};
    ($msg: expr, $pattern:pat => $value:expr) => {{
        use $crate::{
            packet_core::{NetlinkMessage, NetlinkPayload},
            Error,
        };

        let msg = $msg?;
        let (header, payload) = msg.into_parts();
        match payload {
            NetlinkPayload::InnerMessage($pattern) => $value,
            NetlinkPayload::Error(err) => {
                return Err(Error::NetlinkError(err))
            }
            NetlinkPayload::Done(done) => {
                if let Some(code) = done.code {
                    if code != 0 {
                        return Err(Error::NetlinkDumpError(code));
                    }
                }
                return Err(Error::UnexpectedMessage(NetlinkMessage::new(
                    header,
                    NetlinkPayload::Done(done),
                )));
            }
            payload => {
                return Err(Error::UnexpectedMessage(NetlinkMessage::new(
                    header, payload,
                )))
            }
        }
    }};
}

/// Check a response item from a request that only expects an ACK.
///
/// Successful ACK, `Done` and `Noop` messages are ignored. Netlink errors,
/// failed dumps, overruns and unexpected inner messages are returned as
/// errors.
#[macro_export]
macro_rules! try_nl {
    ($msg: expr) => {{
        use $crate::{
            packet_core::{NetlinkMessage, NetlinkPayload},
            Error,
        };

        let msg = $msg?;
        let (header, payload) = msg.into_parts();
        match payload {
            NetlinkPayload::Error(err) if err.is_ack() => {}
            NetlinkPayload::Error(err) => return Err(Error::NetlinkError(err)),
            NetlinkPayload::Done(done) => {
                if let Some(code) = done.code {
                    if code != 0 {
                        return Err(Error::NetlinkDumpError(code));
                    }
                }
            }
            NetlinkPayload::Noop => {}
            payload => {
                return Err(Error::UnexpectedMessage(NetlinkMessage::new(
                    header, payload,
                )))
            }
        }
    }};
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{
        DoneMessage, ErrorMessage, NetlinkHeader, NetlinkMessage,
        NetlinkPayload,
    };

    use crate::packet::{AuditMessage, RuleMessage};
    use crate::Error;

    fn message(
        payload: NetlinkPayload<AuditMessage>,
    ) -> NetlinkMessage<AuditMessage> {
        NetlinkMessage::new(NetlinkHeader::default(), payload)
    }

    fn unwrap_add(
        msg: Result<NetlinkMessage<AuditMessage>, Error>,
    ) -> Result<RuleMessage, Error> {
        Ok(try_audit!(msg, AuditMessage::AddRule))
    }

    fn unwrap_list(
        msg: Result<NetlinkMessage<AuditMessage>, Error>,
    ) -> Result<RuleMessage, Error> {
        Ok(try_audit!(msg, AuditMessage::ListRules(Some(rule)) => rule))
    }

    fn check_ack(
        msg: Result<NetlinkMessage<AuditMessage>, Error>,
    ) -> Result<(), Error> {
        try_nl!(msg);
        Ok(())
    }

    #[test]
    fn try_audit_unwraps_expected_messages() {
        let rule = RuleMessage::default();
        let got = unwrap_add(Ok(message(NetlinkPayload::InnerMessage(
            AuditMessage::AddRule(rule.clone()),
        ))))
        .unwrap();
        assert_eq!(got, rule);

        let got = unwrap_list(Ok(message(NetlinkPayload::InnerMessage(
            AuditMessage::ListRules(Some(rule.clone())),
        ))))
        .unwrap();
        assert_eq!(got, rule);
    }

    #[test]
    fn try_audit_propagates_stream_error() {
        assert!(matches!(
            unwrap_add(Err(Error::RequestFailed)),
            Err(Error::RequestFailed)
        ));
    }

    #[test]
    fn try_audit_maps_error_and_failed_done() {
        let err = ErrorMessage::new(-22, Vec::new(), Vec::new());
        assert!(matches!(
            unwrap_add(Ok(message(NetlinkPayload::Error(err)))),
            Err(Error::NetlinkError(_))
        ));
        assert!(matches!(
            unwrap_add(Ok(message(NetlinkPayload::Done(DoneMessage::new(
                -19
            ))))),
            Err(Error::NetlinkDumpError(-19))
        ));
    }

    #[test]
    fn try_audit_rejects_unexpected_message() {
        assert!(matches!(
            unwrap_add(Ok(message(NetlinkPayload::Noop))),
            Err(Error::UnexpectedMessage(_))
        ));
    }

    #[test]
    fn try_nl_accepts_successful_ack_done_and_noop() {
        let mut ack = ErrorMessage::default();
        ack.code = 0;
        check_ack(Ok(message(NetlinkPayload::Error(ack)))).unwrap();
        check_ack(Ok(message(NetlinkPayload::Done(DoneMessage::new(0)))))
            .unwrap();
        check_ack(Ok(message(NetlinkPayload::Noop))).unwrap();
    }

    #[test]
    fn try_nl_rejects_errors_failed_done_and_overrun() {
        let err = ErrorMessage::new(-22, Vec::new(), Vec::new());
        assert!(matches!(
            check_ack(Ok(message(NetlinkPayload::Error(err)))),
            Err(Error::NetlinkError(_))
        ));
        assert!(matches!(
            check_ack(Ok(message(NetlinkPayload::Done(DoneMessage::new(-19))))),
            Err(Error::NetlinkDumpError(-19))
        ));
        assert!(matches!(
            check_ack(Ok(message(NetlinkPayload::Overrun(vec![1])))),
            Err(Error::UnexpectedMessage(_))
        ));
    }
}
