//! The structured plugin-change warning (SEAM-17 §3.9, INV-MGT-21; SEAM-16 §3.23).
//!
//! [ARCH] Every plugin and provider change response carries one fixed, informational warning: the text of MVP §20
//! L1456, byte for byte, with no confirmation step and no historical compatibility check (MVP §20 L1452-L1458;
//! ADMIN §5 L180). [`Warning::plugin_change`] is the only way to build it, so a route cannot reword it; CT-MGT-21
//! compares the text with the architecture document itself.
//!
//! `change` and `subject` are present exactly when `code` is [`PLUGIN_CHANGE_WARNING_CODE`] (§3.9; SEAM-16 §3.23
//! supplies their values). `refs` arrives with the first route that needs it.

use serde::{Deserialize, Serialize};

/// The warning code of a plugin or provider change (SEAM-17 §3.9).
pub const PLUGIN_CHANGE_WARNING_CODE: &str = "plugin_change_compatibility";

// SEAM-17 INV-MGT-21: text is byte-identical to MVP §20 L1456; CT-MGT-21 pins it against the document.
/// The plugin-change warning text (MVP §20 L1456).
pub const PLUGIN_CHANGE_WARNING_TEXT: &str = "Changing, disabling or removing this plugin may make existing \
data, backups or plugin state unusable and may interrupt services. You are responsible for compatibility, \
migration and recovery. nv-stx does not preserve compatibility with the previous plugin or configuration.";

/// What a plugin or provider change does (SEAM-16 §3.23).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// A new release of the same package.
    Update,
    /// Another package in its place.
    Replace,
    /// A configuration change.
    Reconfigure,
    /// Disabled, kept installed.
    Disable,
    /// Removed.
    Remove,
}

/// The kind of thing a plugin change applies to (SEAM-17 §3.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SubjectKind {
    /// A system installation.
    SystemInstallation,
    /// A tenant installation.
    TenantInstallation,
    /// A provider selection.
    ProviderSelection,
    /// A bucket binding.
    Binding,
}

/// The changed installation, selection or binding (SEAM-17 §3.9 `WarningSubject`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarningSubject {
    /// The subject's kind.
    pub kind: SubjectKind,
    /// The subject's SEAM-02 text ID.
    pub id: String,
    /// The release the change concerns (SEAM-19 `artifact_digest` text form).
    pub release_digest: String,
}

/// A structured warning (SEAM-17 §3.9), as a response body carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Warning {
    /// The warning code.
    pub code: String,
    /// Its text.
    pub text: String,
    /// What the change does; present only for [`PLUGIN_CHANGE_WARNING_CODE`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<ChangeKind>,
    /// What it applies to; present only for [`PLUGIN_CHANGE_WARNING_CODE`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<WarningSubject>,
}

/// Why a warning does not have the §3.9 shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WarningShapeError {
    /// A plugin-change warning whose text is not the MVP §20 L1456 text.
    TextNotCanonical,
    /// A plugin-change warning without `change` or `subject`.
    MissingChangeOrSubject,
    /// Another warning that carries `change` or `subject`.
    UnexpectedChangeOrSubject,
}

impl Warning {
    /// The plugin-change warning for `change` on `subject` (SEAM-17 INV-MGT-21): the fixed code and text.
    #[must_use]
    pub fn plugin_change(change: ChangeKind, subject: WarningSubject) -> Self {
        Self {
            code: PLUGIN_CHANGE_WARNING_CODE.to_owned(),
            text: PLUGIN_CHANGE_WARNING_TEXT.to_owned(),
            change: Some(change),
            subject: Some(subject),
        }
    }

    /// Checks the §3.9 shape: a plugin-change warning has the fixed text and both `change` and `subject`; any other
    /// warning has neither.
    ///
    /// # Errors
    /// The first [`WarningShapeError`] that applies.
    pub fn check_shape(&self) -> Result<(), WarningShapeError> {
        let has_change_parts = self.change.is_some() || self.subject.is_some();
        if self.code == PLUGIN_CHANGE_WARNING_CODE {
            // SEAM-17 INV-MGT-21: never a reworded or shortened text
            if self.text != PLUGIN_CHANGE_WARNING_TEXT {
                return Err(WarningShapeError::TextNotCanonical);
            }
            if self.change.is_none() || self.subject.is_none() {
                return Err(WarningShapeError::MissingChangeOrSubject);
            }
        } else if has_change_parts {
            return Err(WarningShapeError::UnexpectedChangeOrSubject);
        }
        Ok(())
    }
}
