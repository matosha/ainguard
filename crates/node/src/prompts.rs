//! Compiled-in prompt templates; `prompts_dir` in the config overrides them.

pub const SYSTEM: &str = include_str!("../../../prompts/system.md");
pub const CORRECTION: &str = include_str!("../../../prompts/correction.md");
pub const ASK: &str = include_str!("../../../prompts/ask.md");
pub const PROBE: &str = include_str!("../../../prompts/probe.md");
