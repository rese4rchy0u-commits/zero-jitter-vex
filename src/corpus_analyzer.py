"""Real embedded corpus analyzer with DWARF DW_TAG_inlined_subroutine reachability pass.

Supports both:
  - target="arm-cm33": Cross-compiled 32-bit Thumb-2 ARM Cortex-M33 ELF binaries
    (arm-none-eabi-gcc -mcpu=cortex-m33 -mthumb -O2 -g), reporting exact ELF
    Flash (text+rodata+data) and SRAM (data+bss) footprints via arm-none-eabi-size.
  - target="host": Native Linux ELF or macOS Mach-O binaries.

Compares six progressive VEX / SCA regimes across 10 compiled C firmware profiles:
  1. baseline_sbom                 : Package-level SBOM matching.
  2. baseline_sota                 : Standard -O2 static archive (.a) + nm symbol presence.
  3. treatment                     : -ffunction-sections -fdata-sections + linker GC + nm.
  4. ablation_lto_naive_nm         : Whole-program -flto + post-link nm (LTO Inlining Trap).
  5. treatment_specialized         : Capability-specialized compile + section GC + nm.
  6. treatment_specialized_lto_dwarf: Capability-specialized + -flto + linker GC +
                                      DWARF DW_TAG_inlined_subroutine reachability pass
                                      (recovers both cross-TU -flto and intra-TU -O2 inlining).
"""

from __future__ import annotations

import json
import platform
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class MethodMetrics:
    flagged_cves: list[str]
    pruned_cves: list[str]
    tp_count: int
    fp_count: int
    tn_count: int
    fn_count: int
    pruned_ratio: float
    fn_rate: float
    fp_elimination_rate: float


@dataclass(frozen=True)
class SizeBreakdown:
    file_bytes: int
    flash_bytes: int
    sram_bytes: int


@dataclass(frozen=True)
class ProfileEvaluation:
    profile_id: str
    role: str
    total_cves: int
    ground_truth_affected: list[str]
    baseline_bytes: int
    pruned_bytes: int
    lto_bytes: int
    specialized_bytes: int
    specialized_lto_bytes: int
    baseline_flash_bytes: int
    pruned_flash_bytes: int
    lto_flash_bytes: int
    specialized_flash_bytes: int
    specialized_lto_flash_bytes: int
    baseline_sram_bytes: int
    specialized_lto_sram_bytes: int
    size_reduction_pct: float
    specialized_size_reduction_pct: float
    specialized_lto_flash_reduction_pct: float
    baseline_sbom: MethodMetrics
    baseline_sota: MethodMetrics
    treatment: MethodMetrics
    ablation_lto_naive_nm: MethodMetrics
    treatment_specialized: MethodMetrics
    treatment_specialized_lto_dwarf: MethodMetrics
    newly_pruned_vs_sota: list[str]
    newly_pruned_specialized_vs_sota: list[str]
    residual_fps_treatment: list[str]
    residual_fps_specialized: list[str]
    residual_fps_specialized_lto_dwarf: list[str]
    lto_missed_fns: list[str]
    dwarf_recovered_symbols: list[str]


def load_ground_truth(ground_truth_path: Path) -> dict[str, Any]:
    return json.loads(ground_truth_path.read_text(encoding="utf-8"))


def _resolve_tool(target: str, base_name: str) -> str:
    if target == "arm-cm33":
        cand = f"arm-none-eabi-{base_name}"
        if shutil.which(cand):
            return cand
    if shutil.which(base_name):
        return base_name
    raise FileNotFoundError(f"Required binutils tool not found in PATH: {base_name} (target={target})")


def extract_defined_text_symbols(binary_path: Path, *, target: str = "host") -> set[str]:
    """Return defined code symbols (T/t) normalized across ARM ELF, Linux ELF, and Mach-O."""
    if not binary_path.is_file():
        raise FileNotFoundError(f"Compiled binary not found: {binary_path}")

    nm_bin = _resolve_tool(target, "nm")
    proc = subprocess.run(
        [nm_bin, "-n", str(binary_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    strip_leading_underscore = (target == "host" and platform.system() == "Darwin")
    symbols: set[str] = set()
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        sym_type = parts[1]
        if sym_type not in ("T", "t"):
            continue
        name = parts[2]
        if strip_leading_underscore and name.startswith("_"):
            name = name[1:]
        # GCC LTO clones may append `.constprop.0`, `.isra.0`, `.part.0`
        base = name.split(".", 1)[0]
        symbols.add(name)
        symbols.add(base)
    return symbols


def extract_size_breakdown(binary_path: Path, *, target: str = "host") -> SizeBreakdown:
    """Measure ELF Flash (text+data) & SRAM (data+bss) via arm-none-eabi-size / size."""
    fsize = binary_path.stat().st_size
    if target == "arm-cm33" or platform.system() == "Linux":
        size_bin = _resolve_tool(target, "size")
        proc = subprocess.run(
            [size_bin, str(binary_path)],
            check=True,
            capture_output=True,
            text=True,
        )
        lines = [l.strip() for l in proc.stdout.splitlines() if l.strip()]
        if len(lines) >= 2:
            cols = lines[1].split()
            if len(cols) >= 3 and cols[0].isdigit():
                text_b = int(cols[0])
                data_b = int(cols[1])
                bss_b = int(cols[2])
                return SizeBreakdown(
                    file_bytes=fsize,
                    flash_bytes=text_b + data_b,
                    sram_bytes=data_b + bss_b,
                )
    return SizeBreakdown(file_bytes=fsize, flash_bytes=fsize, sram_bytes=0)


_RE_DIE_READELF = re.compile(r"<\d+><([0-9a-fA-F]+)>:\s+Abbrev Number:\s+\d+\s+\((DW_TAG_\w+)\)")
_RE_ATTR_NAME_READELF = re.compile(r"DW_AT_name\s*:\s*(?:\([^)]*\):\s*)?(\S+)")
_RE_ATTR_ORIGIN_READELF = re.compile(r"DW_AT_abstract_origin\s*:\s*<0x([0-9a-fA-F]+)>")
_RE_ATTR_LOWPC_READELF = re.compile(r"DW_AT_(?:low_pc|ranges)\s*:")

_RE_DIE_MAC = re.compile(r"0x([0-9a-fA-F]+):\s+(DW_TAG_\w+)")
_RE_ATTR_NAME_MAC = re.compile(r'DW_AT_name\s*\("([^"]+)"\)')
_RE_ATTR_ORIGIN_MAC = re.compile(r'DW_AT_abstract_origin\s*\(0x[0-9a-fA-F]+\s+"([^"]+)"\)')
_RE_ATTR_ORIGIN_OFF_MAC = re.compile(r"DW_AT_abstract_origin\s*\(0x([0-9a-fA-F]+)\)")
_RE_ATTR_LOWPC_MAC = re.compile(r"DW_AT_(?:low_pc|ranges)\s*\(")


def extract_dwarf_live_functions(binary_path: Path, *, target: str = "host") -> set[str]:
    """Extract live functions from DWARF DW_TAG_subprogram + DW_TAG_inlined_subroutine.

    Recovers symbols erased from .symtab by cross-module -flto or intra-TU -O2 inlining
    by resolving DW_AT_abstract_origin DIEs of every concrete (low_pc/ranges-bearing)
    subprogram and inlined subroutine.
    """
    if target == "host" and platform.system() == "Darwin":
        if shutil.which("dwarfdump") is None:
            return set()
        dsym_path = Path(f"{binary_path}.dSYM")
        inspect_target = dsym_path if dsym_path.exists() else binary_path
        proc = subprocess.run(
            ["dwarfdump", "--debug-info", str(inspect_target)],
            check=True,
            capture_output=True,
            text=True,
            errors="replace",
        )
        return _parse_dwarfdump_mac(proc.stdout)

    readelf_bin = _resolve_tool(target, "readelf")
    proc = subprocess.run(
        [readelf_bin, "--debug-dump=info", str(binary_path)],
        check=True,
        capture_output=True,
        text=True,
        errors="replace",
    )
    return _parse_readelf_dwarf(proc.stdout)


def _parse_readelf_dwarf(text: str) -> set[str]:
    die_names: dict[int, str] = {}
    live_names: set[str] = set()
    live_origins: set[int] = set()

    cur_off: int | None = None
    cur_tag: str | None = None
    cur_name: str | None = None
    cur_origin: int | None = None
    cur_has_code = False

    def flush() -> None:
        if cur_off is None or cur_tag is None:
            return
        if cur_name:
            die_names[cur_off] = cur_name
        if cur_tag == "DW_TAG_inlined_subroutine":
            if cur_name:
                live_names.add(cur_name)
            if cur_origin is not None:
                live_origins.add(cur_origin)
        elif cur_tag == "DW_TAG_subprogram" and cur_has_code:
            if cur_name:
                live_names.add(cur_name)
            if cur_origin is not None:
                live_origins.add(cur_origin)

    for line in text.splitlines():
        m_die = _RE_DIE_READELF.search(line)
        if m_die:
            flush()
            cur_off = int(m_die.group(1), 16)
            cur_tag = m_die.group(2)
            cur_name = None
            cur_origin = None
            cur_has_code = False
            continue
        if cur_tag not in ("DW_TAG_subprogram", "DW_TAG_inlined_subroutine"):
            continue
        m_name = _RE_ATTR_NAME_READELF.search(line)
        if m_name:
            cur_name = m_name.group(1)
            continue
        m_orig = _RE_ATTR_ORIGIN_READELF.search(line)
        if m_orig:
            cur_origin = int(m_orig.group(1), 16)
            continue
        if _RE_ATTR_LOWPC_READELF.search(line):
            cur_has_code = True

    flush()
    for orig in live_origins:
        resolved = die_names.get(orig)
        if resolved:
            live_names.add(resolved)
    return live_names


def _parse_dwarfdump_mac(text: str) -> set[str]:
    die_names: dict[int, str] = {}
    live_names: set[str] = set()
    live_origins: set[int] = set()

    cur_off: int | None = None
    cur_tag: str | None = None
    cur_name: str | None = None
    cur_origin_off: int | None = None
    cur_has_code = False

    def flush() -> None:
        if cur_off is None or cur_tag is None:
            return
        if cur_name:
            die_names[cur_off] = cur_name
        if cur_tag == "DW_TAG_inlined_subroutine":
            if cur_name:
                live_names.add(cur_name)
            if cur_origin_off is not None:
                live_origins.add(cur_origin_off)
        elif cur_tag == "DW_TAG_subprogram" and cur_has_code:
            if cur_name:
                live_names.add(cur_name)
            if cur_origin_off is not None:
                live_origins.add(cur_origin_off)

    for line in text.splitlines():
        m_die = _RE_DIE_MAC.search(line)
        if m_die:
            flush()
            cur_off = int(m_die.group(1), 16)
            cur_tag = m_die.group(2)
            cur_name = None
            cur_origin_off = None
            cur_has_code = False
            continue
        if cur_tag not in ("DW_TAG_subprogram", "DW_TAG_inlined_subroutine"):
            continue
        m_name = _RE_ATTR_NAME_MAC.search(line)
        if m_name:
            cur_name = m_name.group(1)
            continue
        m_orig_named = _RE_ATTR_ORIGIN_MAC.search(line)
        if m_orig_named:
            cur_name = m_orig_named.group(1)
            continue
        m_orig_off = _RE_ATTR_ORIGIN_OFF_MAC.search(line)
        if m_orig_off:
            cur_origin_off = int(m_orig_off.group(1), 16)
            continue
        if _RE_ATTR_LOWPC_MAC.search(line):
            cur_has_code = True

    flush()
    for orig in live_origins:
        resolved = die_names.get(orig)
        if resolved:
            live_names.add(resolved)
    return live_names


def _score_method(
    all_cve_ids: list[str],
    flagged: set[str],
    ground_truth_affected: set[str],
) -> MethodMetrics:
    total = len(all_cve_ids)
    flagged_list = [cid for cid in all_cve_ids if cid in flagged]
    pruned_list = [cid for cid in all_cve_ids if cid not in flagged]

    tp = len(flagged & ground_truth_affected)
    fp = len(flagged - ground_truth_affected)
    fn = len(ground_truth_affected - flagged)
    tn = total - tp - fp - fn

    pruned_ratio = (len(pruned_list) / total) if total else 0.0
    fn_rate = (fn / len(ground_truth_affected)) if ground_truth_affected else 0.0
    non_affected_total = total - len(ground_truth_affected)
    fp_elimination_rate = (tn / non_affected_total) if non_affected_total else 1.0

    return MethodMetrics(
        flagged_cves=flagged_list,
        pruned_cves=pruned_list,
        tp_count=tp,
        fp_count=fp,
        tn_count=tn,
        fn_count=fn,
        pruned_ratio=round(pruned_ratio, 6),
        fn_rate=round(fn_rate, 6),
        fp_elimination_rate=round(fp_elimination_rate, 6),
    )


def _match_cves(cves: list[dict[str, Any]], syms: set[str]) -> set[str]:
    return {
        str(c["cve_id"])
        for c in cves
        if any(sym in syms for sym in c["tracked_symbols"])
    }


def evaluate_profile(
    profile_entry: dict[str, Any],
    cves: list[dict[str, Any]],
    bin_dir: Path,
    *,
    target: str = "host",
) -> ProfileEvaluation:
    profile_id = str(profile_entry["id"])
    role = str(profile_entry["role"])
    baseline_bin = bin_dir / f"{profile_id}_baseline"
    pruned_bin = bin_dir / f"{profile_id}_pruned"
    lto_bin = bin_dir / f"{profile_id}_lto"
    spec_bin = bin_dir / f"{profile_id}_specialized"
    spec_lto_bin = bin_dir / f"{profile_id}_specialized_lto"

    baseline_syms = extract_defined_text_symbols(baseline_bin, target=target)
    pruned_syms = extract_defined_text_symbols(pruned_bin, target=target)
    lto_syms = extract_defined_text_symbols(lto_bin, target=target)
    spec_syms = extract_defined_text_symbols(spec_bin, target=target)
    spec_lto_nm_syms = extract_defined_text_symbols(spec_lto_bin, target=target)
    spec_lto_dwarf_syms = extract_dwarf_live_functions(spec_lto_bin, target=target)
    spec_lto_combined_syms = spec_lto_nm_syms | spec_lto_dwarf_syms

    all_cve_ids = [str(c["cve_id"]) for c in cves]
    gt_affected = {
        str(c["cve_id"])
        for c in cves
        if profile_id in c.get("affected_profiles", [])
    }

    sbom_flagged = set(all_cve_ids)
    sota_flagged = _match_cves(cves, baseline_syms)
    treatment_flagged = _match_cves(cves, pruned_syms)
    lto_flagged = _match_cves(cves, lto_syms)
    spec_flagged = _match_cves(cves, spec_syms)
    spec_lto_dwarf_flagged = _match_cves(cves, spec_lto_combined_syms)

    sz_base = extract_size_breakdown(baseline_bin, target=target)
    sz_pruned = extract_size_breakdown(pruned_bin, target=target)
    sz_lto = extract_size_breakdown(lto_bin, target=target)
    sz_spec = extract_size_breakdown(spec_bin, target=target)
    sz_speclto = extract_size_breakdown(spec_lto_bin, target=target)

    size_reduction_pct = (
        round((1.0 - (sz_pruned.flash_bytes / sz_base.flash_bytes)) * 100.0, 2)
        if sz_base.flash_bytes > 0
        else 0.0
    )
    spec_size_reduction_pct = (
        round((1.0 - (sz_spec.flash_bytes / sz_base.flash_bytes)) * 100.0, 2)
        if sz_base.flash_bytes > 0
        else 0.0
    )
    speclto_flash_red_pct = (
        round((1.0 - (sz_speclto.flash_bytes / sz_base.flash_bytes)) * 100.0, 2)
        if sz_base.flash_bytes > 0
        else 0.0
    )

    m_sbom = _score_method(all_cve_ids, sbom_flagged, gt_affected)
    m_sota = _score_method(all_cve_ids, sota_flagged, gt_affected)
    m_treat = _score_method(all_cve_ids, treatment_flagged, gt_affected)
    m_lto = _score_method(all_cve_ids, lto_flagged, gt_affected)
    m_spec = _score_method(all_cve_ids, spec_flagged, gt_affected)
    m_speclto_dwarf = _score_method(all_cve_ids, spec_lto_dwarf_flagged, gt_affected)

    newly_pruned = [
        cid for cid in all_cve_ids if cid in sota_flagged and cid not in treatment_flagged
    ]
    newly_pruned_spec = [
        cid for cid in all_cve_ids if cid in sota_flagged and cid not in spec_flagged
    ]
    residual_fps = [
        cid for cid in all_cve_ids if cid in treatment_flagged and cid not in gt_affected
    ]
    residual_fps_spec = [
        cid for cid in all_cve_ids if cid in spec_flagged and cid not in gt_affected
    ]
    residual_fps_speclto = [
        cid for cid in all_cve_ids if cid in spec_lto_dwarf_flagged and cid not in gt_affected
    ]
    lto_missed = [
        cid for cid in all_cve_ids if cid in gt_affected and cid not in lto_flagged
    ]

    tracked_all = {sym for c in cves for sym in c["tracked_symbols"]}
    dwarf_recovered = sorted(
        sym for sym in tracked_all if sym in spec_lto_dwarf_syms and sym not in spec_lto_nm_syms
    )

    return ProfileEvaluation(
        profile_id=profile_id,
        role=role,
        total_cves=len(all_cve_ids),
        ground_truth_affected=[cid for cid in all_cve_ids if cid in gt_affected],
        baseline_bytes=sz_base.file_bytes,
        pruned_bytes=sz_pruned.file_bytes,
        lto_bytes=sz_lto.file_bytes,
        specialized_bytes=sz_spec.file_bytes,
        specialized_lto_bytes=sz_speclto.file_bytes,
        baseline_flash_bytes=sz_base.flash_bytes,
        pruned_flash_bytes=sz_pruned.flash_bytes,
        lto_flash_bytes=sz_lto.flash_bytes,
        specialized_flash_bytes=sz_spec.flash_bytes,
        specialized_lto_flash_bytes=sz_speclto.flash_bytes,
        baseline_sram_bytes=sz_base.sram_bytes,
        specialized_lto_sram_bytes=sz_speclto.sram_bytes,
        size_reduction_pct=size_reduction_pct,
        specialized_size_reduction_pct=spec_size_reduction_pct,
        specialized_lto_flash_reduction_pct=speclto_flash_red_pct,
        baseline_sbom=m_sbom,
        baseline_sota=m_sota,
        treatment=m_treat,
        ablation_lto_naive_nm=m_lto,
        treatment_specialized=m_spec,
        treatment_specialized_lto_dwarf=m_speclto_dwarf,
        newly_pruned_vs_sota=newly_pruned,
        newly_pruned_specialized_vs_sota=newly_pruned_spec,
        residual_fps_treatment=residual_fps,
        residual_fps_specialized=residual_fps_spec,
        residual_fps_specialized_lto_dwarf=residual_fps_speclto,
        lto_missed_fns=lto_missed,
        dwarf_recovered_symbols=dwarf_recovered,
    )


def count_manifest_loc(repo_root: Path) -> int:
    """Quantify capability-specialization manifest effort (non-empty, non-comment lines)."""
    total = 0
    for rel in ("corpus/config/mbedtls_user_config.h", "corpus/config/lwipopts.h"):
        p = repo_root / rel
        if p.is_file():
            for line in p.read_text(encoding="utf-8").splitlines():
                s = line.strip()
                if s.startswith(("#ifdef ZJVEX_", "#ifndef ZJVEX_", "#undef ", "#define ZJVEX_")):
                    total += 1
    return total


def evaluate_corpus(repo_root: Path, *, target: str = "host") -> dict[str, Any]:
    gt_path = repo_root / "corpus" / "cve_ground_truth.json"
    build_subdir = "corpus-arm-cm33" if target == "arm-cm33" else "corpus"
    bin_dir = repo_root / "build" / build_subdir / "bin"
    gt = load_ground_truth(gt_path)

    cves = gt["cves"]
    profiles = gt["profiles"]
    evaluations = [evaluate_profile(p, cves, bin_dir, target=target) for p in profiles]

    total_pairs = sum(ev.total_cves for ev in evaluations)
    total_gt_affected = sum(len(ev.ground_truth_affected) for ev in evaluations)
    total_gt_unaffected = total_pairs - total_gt_affected

    def _agg(attr: str) -> dict[str, Any]:
        tp = sum(getattr(ev, attr).tp_count for ev in evaluations)
        fp = sum(getattr(ev, attr).fp_count for ev in evaluations)
        tn = sum(getattr(ev, attr).tn_count for ev in evaluations)
        fn = sum(getattr(ev, attr).fn_count for ev in evaluations)
        flagged = tp + fp
        pruned = tn + fn
        return {
            "total_pairs": total_pairs,
            "flagged_alerts": flagged,
            "pruned_alerts": pruned,
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "pruned_ratio": round(pruned / total_pairs, 6) if total_pairs else 0.0,
            "fn_rate": round(fn / total_gt_affected, 6) if total_gt_affected else 0.0,
            "fp_elimination_rate": (
                round(tn / total_gt_unaffected, 6) if total_gt_unaffected else 1.0
            ),
        }

    sbom_agg = _agg("baseline_sbom")
    sota_agg = _agg("baseline_sota")
    treat_agg = _agg("treatment")
    lto_agg = _agg("ablation_lto_naive_nm")
    spec_agg = _agg("treatment_specialized")
    speclto_dwarf_agg = _agg("treatment_specialized_lto_dwarf")

    total_base_flash = sum(ev.baseline_flash_bytes for ev in evaluations)
    total_pruned_flash = sum(ev.pruned_flash_bytes for ev in evaluations)
    total_lto_flash = sum(ev.lto_flash_bytes for ev in evaluations)
    total_spec_flash = sum(ev.specialized_flash_bytes for ev in evaluations)
    total_speclto_flash = sum(ev.specialized_lto_flash_bytes for ev in evaluations)
    total_base_sram = sum(ev.baseline_sram_bytes for ev in evaluations)
    total_speclto_sram = sum(ev.specialized_lto_sram_bytes for ev in evaluations)

    sota_fp = sota_agg["fp"]
    treat_fp = treat_agg["fp"]
    spec_fp = spec_agg["fp"]
    speclto_fp = speclto_dwarf_agg["fp"]

    return {
        "corpus_name": gt["corpus_name"],
        "target": target,
        "platform": (
            "ARM Cortex-M33 Thumb-2 ELF (arm-none-eabi-gcc)"
            if target == "arm-cm33"
            else f"{platform.system()}/{platform.machine()}"
        ),
        "libraries": gt["libraries"],
        "profile_count": len(evaluations),
        "cve_count": len(cves),
        "manifest_directive_loc": count_manifest_loc(repo_root),
        "ground_truth_affected_pairs": total_gt_affected,
        "ground_truth_unaffected_pairs": total_gt_unaffected,
        "aggregate": {
            "baseline_sbom": sbom_agg,
            "baseline_sota": sota_agg,
            "treatment": treat_agg,
            "ablation_lto_naive_nm": lto_agg,
            "treatment_specialized": spec_agg,
            "treatment_specialized_lto_dwarf": speclto_dwarf_agg,
            "newly_pruned_vs_sota_total": sum(len(ev.newly_pruned_vs_sota) for ev in evaluations),
            "newly_pruned_specialized_vs_sota_total": sum(
                len(ev.newly_pruned_specialized_vs_sota) for ev in evaluations
            ),
            "residual_fp_reduction_vs_sota_pct": (
                round(((sota_fp - treat_fp) / sota_fp) * 100.0, 2) if sota_fp > 0 else 0.0
            ),
            "specialized_residual_fp_reduction_vs_sota_pct": (
                round(((sota_fp - spec_fp) / sota_fp) * 100.0, 2) if sota_fp > 0 else 0.0
            ),
            "speclto_dwarf_residual_fp_reduction_vs_sota_pct": (
                round(((sota_fp - speclto_fp) / sota_fp) * 100.0, 2) if sota_fp > 0 else 0.0
            ),
            "total_baseline_bytes": sum(ev.baseline_bytes for ev in evaluations),
            "total_pruned_bytes": sum(ev.pruned_bytes for ev in evaluations),
            "total_lto_bytes": sum(ev.lto_bytes for ev in evaluations),
            "total_specialized_bytes": sum(ev.specialized_bytes for ev in evaluations),
            "total_specialized_lto_bytes": sum(ev.specialized_lto_bytes for ev in evaluations),
            "total_baseline_flash_bytes": total_base_flash,
            "total_pruned_flash_bytes": total_pruned_flash,
            "total_lto_flash_bytes": total_lto_flash,
            "total_specialized_flash_bytes": total_spec_flash,
            "total_specialized_lto_flash_bytes": total_speclto_flash,
            "total_baseline_sram_bytes": total_base_sram,
            "total_specialized_lto_sram_bytes": total_speclto_sram,
            "total_size_reduction_pct": (
                round((1.0 - (total_pruned_flash / total_base_flash)) * 100.0, 2)
                if total_base_flash
                else 0.0
            ),
            "total_specialized_size_reduction_pct": (
                round((1.0 - (total_spec_flash / total_base_flash)) * 100.0, 2)
                if total_base_flash
                else 0.0
            ),
            "total_speclto_flash_reduction_pct": (
                round((1.0 - (total_speclto_flash / total_base_flash)) * 100.0, 2)
                if total_base_flash
                else 0.0
            ),
            "total_speclto_sram_reduction_pct": (
                round((1.0 - (total_speclto_sram / total_base_sram)) * 100.0, 2)
                if total_base_sram
                else 0.0
            ),
            "mean_size_reduction_pct": round(
                sum(ev.size_reduction_pct for ev in evaluations) / len(evaluations), 2
            ),
            "mean_specialized_size_reduction_pct": round(
                sum(ev.specialized_size_reduction_pct for ev in evaluations) / len(evaluations), 2
            ),
            "mean_speclto_flash_reduction_pct": round(
                sum(ev.specialized_lto_flash_reduction_pct for ev in evaluations) / len(evaluations),
                2,
            ),
            "dwarf_recovered_symbol_instances": sum(
                len(ev.dwarf_recovered_symbols) for ev in evaluations
            ),
        },
        "profiles": [asdict(ev) for ev in evaluations],
    }
