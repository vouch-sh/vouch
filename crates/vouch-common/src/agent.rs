// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Attribution for a credential request made by an AI coding agent.
//!
//! The CLI detects the agent and states what it found in custom claims of
//! its DPoP proof. The server copies those claims into AWS session tags, the
//! `vouch` trusted identity propagation claim, and the audit log. Every field
//! is the client's own assertion: it narrows what the caller receives and
//! supports attribution, and it must never grant access.

use serde::{Deserialize, Serialize};

/// What the CLI found when it detected an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAttribution {
    /// The agent's name, e.g. `claude-code`, or the `AI_AGENT` value verbatim.
    pub name: String,
    /// The agent's own session or thread ID, when it exports one.
    pub session: Option<AgentSessionId>,
    /// How the agent was detected.
    pub evidence: AgentEvidence,
}

impl AgentAttribution {
    /// A credential cache key component that tells attributions apart.
    ///
    /// Credentials minted for one agent session carry that session's tags,
    /// so they must not be served to another session, another agent, or the
    /// same agent detected another way.
    #[must_use]
    pub fn cache_discriminator(&self) -> String {
        let session = self.session.as_ref().map_or("", AgentSessionId::as_str);
        format!("{}#{session}#{}", self.name, self.evidence.as_str())
    }
}

/// How the CLI detected the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentEvidence {
    /// An environment variable the agent sets in the shells it spawns.
    #[serde(rename = "env")]
    Env,
    /// An agent binary among the CLI's parent processes.
    #[serde(rename = "process")]
    Process,
    /// Both of the above.
    #[serde(rename = "env+process")]
    EnvAndProcess,
}

impl AgentEvidence {
    /// The wire form, also used as the AWS tag and TIP claim value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::Process => "process",
            Self::EnvAndProcess => "env+process",
        }
    }
}

/// An agent session ID that both AWS consumers accept.
///
/// The character set is the intersection of the STS session tag value
/// pattern and the IAM trusted identity propagation source-value rules
/// (letters, numbers, and `_ . : / = + - @`, at most 128 characters), with
/// letters read as ASCII and spaces excluded. A value outside it is refused,
/// so the CLI drops it and the server rejects a proof that carries it, rather
/// than STS failing the federation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AgentSessionId(String);

impl AgentSessionId {
    /// Longest accepted ID: the trusted identity propagation value limit.
    pub const MAX_LEN: usize = 128;

    /// Validate a session ID.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidAgentSessionId`] when the value is empty, longer
    /// than [`Self::MAX_LEN`], or holds a character outside the set above.
    pub fn parse(value: &str) -> Result<Self, InvalidAgentSessionId> {
        let allowed = |c: char| c.is_ascii_alphanumeric() || "_.:/=+-@".contains(c);
        if (1..=Self::MAX_LEN).contains(&value.len()) && value.chars().all(allowed) {
            Ok(Self(value.to_owned()))
        } else {
            Err(InvalidAgentSessionId)
        }
    }

    /// The validated ID.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AgentSessionId {
    type Error = InvalidAgentSessionId;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<AgentSessionId> for String {
    fn from(id: AgentSessionId) -> Self {
        id.0
    }
}

/// A session ID outside the accepted character set or length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("agent session ID must be 1-128 characters of letters, digits, and _.:/=+-@")]
pub struct InvalidAgentSessionId;

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test assertions")]
mod tests {
    use super::*;

    #[test]
    fn session_id_accepts_the_shapes_agents_export() {
        for ok in [
            "9dd291bf-5d22-4112-9442-6bdb70abd10e",
            "T-01a23088-452b-732d-aa36-8e4103be2f0d",
            "session_014nPXZGPxvdKBdgAYwo3GUk",
        ] {
            assert_eq!(AgentSessionId::parse(ok).unwrap().as_str(), ok);
        }
    }

    #[test]
    fn session_id_refuses_what_sts_or_tip_would_refuse() {
        let too_long = "a".repeat(AgentSessionId::MAX_LEN + 1);
        for bad in [
            "",
            "has space",
            "o'malley",
            "comma,sep",
            "jürgen",
            too_long.as_str(),
        ] {
            assert_eq!(
                AgentSessionId::parse(bad),
                Err(InvalidAgentSessionId),
                "{bad}"
            );
        }
        let at_limit = "a".repeat(AgentSessionId::MAX_LEN);
        assert!(AgentSessionId::parse(&at_limit).is_ok());
    }

    #[test]
    fn session_id_deserialization_validates() {
        assert!(serde_json::from_str::<AgentSessionId>("\"ok-1\"").is_ok());
        assert!(serde_json::from_str::<AgentSessionId>("\"not ok\"").is_err());
    }

    #[test]
    fn cache_discriminator_separates_sessions_and_evidence() {
        let base = AgentAttribution {
            name: "claude-code".to_string(),
            session: Some(AgentSessionId::parse("s1").unwrap()),
            evidence: AgentEvidence::Env,
        };
        let other_session = AgentAttribution {
            session: Some(AgentSessionId::parse("s2").unwrap()),
            ..base.clone()
        };
        let no_session = AgentAttribution {
            session: None,
            ..base.clone()
        };
        let other_evidence = AgentAttribution {
            evidence: AgentEvidence::EnvAndProcess,
            ..base.clone()
        };
        let keys = [&base, &other_session, &no_session, &other_evidence]
            .map(AgentAttribution::cache_discriminator);
        let unique: std::collections::HashSet<_> = keys.iter().collect();
        assert_eq!(unique.len(), keys.len(), "{keys:?}");
    }

    #[test]
    fn evidence_wire_form_matches_as_str() {
        for e in [
            AgentEvidence::Env,
            AgentEvidence::Process,
            AgentEvidence::EnvAndProcess,
        ] {
            assert_eq!(serde_json::to_value(e).unwrap(), e.as_str());
        }
        assert!(serde_json::from_str::<AgentEvidence>("\"telepathy\"").is_err());
    }
}
