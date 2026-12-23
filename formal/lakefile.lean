import Lake
open Lake DSL

package «zero_jitter_vex» where
  moreLeanArgs := #["-DwarningAsError=true"]

@[default_target]
lean_lib «ZeroJitterVex» where
  roots := #[`ZeroJitterVex.Soundness]
