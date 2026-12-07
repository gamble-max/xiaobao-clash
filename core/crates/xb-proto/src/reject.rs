//! Reject outbound handler immediately dropping or resetting disallowed flows.

use async_trait::async_trait;

use crate::{
    BoxedStream, DialTarget, OutboundConnector, OutboundPlan, OutboundUdpSocket, ProtoError,
};

/// Reject outbound handler immediately returning [`ProtoError::Rejected`].
pub struct RejectConnector {
    tag: String,
}

impl RejectConnector {
    pub fn new(tag: impl Into<String>) -> Self {
        Self { tag: tag.into() }
    }
}

#[async_trait]
impl OutboundConnector for RejectConnector {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol_name(&self) -> &'static str {
        "reject"
    }

    fn supports_udp(&self) -> bool {
        false
    }

    async fn plan_connect(&self, _target: &DialTarget) -> Result<OutboundPlan, ProtoError> {
        Err(ProtoError::Rejected)
    }

    async fn connect_tcp(&self, _target: &DialTarget) -> Result<BoxedStream, ProtoError> {
        Err(ProtoError::Rejected)
    }

    async fn bind_udp(&self) -> Result<Box<dyn OutboundUdpSocket>, ProtoError> {
        Err(ProtoError::Rejected)
    }
}
