#!/usr/bin/env bash
# ==============================================================================
# Rikka (Security Audit Testing) — Project Sync Installer (by Uben Wisnu)
# ------------------------------------------------------------------------------
# Synchronizes all 6 cognitive layers (souls, rules, skills, styles, workflows,
# memorys) plus machine-readable contracts (schemas, standards) from this
# repository into a target workspace across `.agents/` (and `.claude/`,
# `.cursor/`, `.gemini/` when present or requested).
#
# Security & Hygiene Features (v1.5.1):
#   - Strict namespace validation (`^[a-zA-Z0-9_-]+$`) against path traversal
#   - Full ancestor-chain symlink inspection (`assert_no_symlink_chain`) from
#     TARGET_ROOT down to every intermediate subdirectory and target file
#   - Supports `--dry-run` to preview changes without modifying disk
#   - Validates `.rikka-manifest` entries strictly against namespace containment
#     and canonical root prefix before removing stale files
#
# Usage:
#   ./scripts/sync-to-project.sh /path/to/target-project [--all-dirs] [--namespace=rikka] [--dry-run]
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
TARGET_ROOT=""
SYNC_ALL="false"
DRY_RUN="false"
NAMESPACE="rikka"

for arg in "$@"; do
    case "${arg}" in
        --all-dirs)
            SYNC_ALL="true"
            ;;
        --dry-run)
            DRY_RUN="true"
            ;;
        --namespace=*)
            NAMESPACE="${arg#--namespace=}"
            ;;
        -h|--help)
            echo "Usage: $0 /path/to/target-project [--all-dirs] [--namespace=rikka] [--dry-run]"
            exit 0
            ;;
        --*)
            echo "Error: Unknown option: ${arg}" >&2
            exit 1
            ;;
        *)
            if [[ -z "${TARGET_ROOT}" ]]; then
                TARGET_ROOT="${arg}"
            else
                echo "Error: Unexpected positional argument: ${arg}" >&2
                exit 1
            fi
            ;;
    esac
done

if [[ -z "${TARGET_ROOT}" ]]; then
    echo "Usage: $0 /path/to/target-project [--all-dirs] [--namespace=rikka] [--dry-run]" >&2
    exit 1
fi

if [[ ! "${NAMESPACE}" =~ ^[a-zA-Z0-9_-]+$ ]]; then
    echo "Error: Invalid --namespace='${NAMESPACE}'. Only [a-zA-Z0-9_-]+ is allowed." >&2
    exit 1
fi

if [[ -L "${TARGET_ROOT}" ]]; then
    echo "Error: Refusing to sync into a symlinked target root: ${TARGET_ROOT}" >&2
    exit 1
fi

if [[ ! -d "${TARGET_ROOT}" ]]; then
    echo "Error: Target directory does not exist: ${TARGET_ROOT}" >&2
    exit 1
fi

TARGET_ROOT="$(cd "${TARGET_ROOT}" && pwd -P)"

# Verify every existing path segment from base_root down to target_path is a non-symlink inside base_root
assert_no_symlink_chain() {
    local base_root="$1"
    local target_path="$2"

    case "${target_path}" in
        "${base_root}"/*) ;;
        *)
            echo "Error: Path escapes target root (${target_path}); aborting." >&2
            exit 1
            ;;
    esac

    local rel="${target_path#${base_root}/}"
    local cursor="${base_root}"
    local IFS='/'
    read -r -a parts <<< "${rel}"
    for part in "${parts[@]}"; do
        [[ -z "${part}" ]] && continue
        if [[ "${part}" == "." || "${part}" == ".." ]]; then
            echo "Error: Dot-segment detected in path (${target_path}); aborting." >&2
            exit 1
        fi
        cursor="${cursor}/${part}"
        if [[ -L "${cursor}" ]]; then
            echo "Error: Ancestor or target symlink detected (${cursor}); aborting." >&2
            exit 1
        fi
    done

    if [[ -d "${cursor}" ]]; then
        local resolved_dir
        resolved_dir="$(cd "${cursor}" && pwd -P)"
        case "${resolved_dir}/" in
            "${base_root}/"*) ;;
            *)
                echo "Error: Canonical directory escapes target root (${resolved_dir}); aborting." >&2
                exit 1
                ;;
        esac
    fi
}

AGENT_ROOTS=(".agents")
for candidate in ".claude" ".cursor" ".gemini"; do
    if [[ -d "${TARGET_ROOT}/${candidate}" || "${SYNC_ALL}" == "true" ]]; then
        AGENT_ROOTS+=("${candidate}")
    fi
done

LAYERS=("souls" "rules" "skills" "styles" "workflows" "memorys")
CONTRACT_LAYERS=("schemas" "standards")
MANIFEST_ENTRY_REGEX="^(souls|rules|skills|styles|workflows|memorys)/${NAMESPACE}/[A-Za-z0-9._/-]+\.md$|^(schemas|standards)/${NAMESPACE}/[A-Za-z0-9._/-]+\.json$"

copy_regular_file() {
    local src="$1"
    local dst="$2"

    if [[ -L "${src}" ]]; then
        echo "Error: Source symlink detected (${src}); aborting." >&2
        exit 1
    fi

    assert_no_symlink_chain "${TARGET_ROOT}" "${dst}"

    if [[ "${DRY_RUN}" == "true" ]]; then
        echo "[DRY-RUN] copy ${src#${REPO_ROOT}/} -> ${dst#${TARGET_ROOT}/}"
        return 0
    fi

    local dst_dir
    dst_dir="$(dirname "${dst}")"
    mkdir -p "${dst_dir}"
    assert_no_symlink_chain "${TARGET_ROOT}" "${dst_dir}"
    assert_no_symlink_chain "${TARGET_ROOT}" "${dst}"

    local tmp_dst
    tmp_dst="$(mktemp "${dst_dir}/.rikka-tmp.XXXXXX")"
    assert_no_symlink_chain "${TARGET_ROOT}" "${tmp_dst}"
    if [[ -L "${tmp_dst}" ]]; then
        rm -f "${tmp_dst}"
        echo "[ABORT] Temporary file is a symlink: ${tmp_dst}" >&2
        exit 1
    fi
    if ! cat "${src}" > "${tmp_dst}"; then
        rm -f "${tmp_dst}"
        exit 1
    fi
    chmod 0644 "${tmp_dst}"
    mv -f "${tmp_dst}" "${dst}"
}

is_safe_manifest_entry() {
    local entry="$1"
    if [[ -z "${entry}" || "${entry}" == /* || "${entry}" == *..* || "${entry}" == *//* || "${entry}" == *\\* ]]; then
        return 1
    fi
    if [[ ! "${entry}" =~ ${MANIFEST_ENTRY_REGEX} ]]; then
        return 1
    fi
    return 0
}

for root_dir in "${AGENT_ROOTS[@]}"; do
    root_path="${TARGET_ROOT}/${root_dir}"
    assert_no_symlink_chain "${TARGET_ROOT}" "${root_path}"

    manifest_file="${root_path}/skills/${NAMESPACE}/.rikka-manifest"
    declare -a new_manifest=()

    for layer in "${LAYERS[@]}"; do
        dest_base="${root_path}/${layer}/${NAMESPACE}"
        assert_no_symlink_chain "${TARGET_ROOT}" "${dest_base}"

        while IFS= read -r -d '' src_file; do
            rel="${src_file#${REPO_ROOT}/${layer}/}"
            dst_file="${dest_base}/${rel}"
            copy_regular_file "${src_file}" "${dst_file}"
            new_manifest+=("${layer}/${NAMESPACE}/${rel}")
        done < <(find "${REPO_ROOT}/${layer}" -type f -name '*.md' -print0 | sort -z)
    done

    orchestrator_dst="${root_path}/skills/${NAMESPACE}/SKILL.md"
    copy_regular_file "${REPO_ROOT}/SKILL.md" "${orchestrator_dst}"
    new_manifest+=("skills/${NAMESPACE}/SKILL.md")

    for contract_layer in "${CONTRACT_LAYERS[@]}"; do
        if [[ -d "${REPO_ROOT}/${contract_layer}" ]]; then
            dest_base="${root_path}/${contract_layer}/${NAMESPACE}"
            assert_no_symlink_chain "${TARGET_ROOT}" "${dest_base}"

            while IFS= read -r -d '' src_file; do
                rel="${src_file#${REPO_ROOT}/${contract_layer}/}"
                dst_file="${dest_base}/${rel}"
                copy_regular_file "${src_file}" "${dst_file}"
                new_manifest+=("${contract_layer}/${NAMESPACE}/${rel}")
            done < <(find "${REPO_ROOT}/${contract_layer}" -maxdepth 1 -type f -name '*.json' -print0 | sort -z)
        fi
    done

    if [[ -f "${manifest_file}" && ! -L "${manifest_file}" ]]; then
        assert_no_symlink_chain "${TARGET_ROOT}" "${manifest_file}"
        real_agent_root=""
        if [[ -d "${root_path}" ]]; then
            real_agent_root="$(cd "${root_path}" && pwd -P)"
        fi

        while IFS= read -r old_rel || [[ -n "${old_rel}" ]]; do
            old_rel="${old_rel%$'\r'}"
            [[ -z "${old_rel}" ]] && continue

            if ! is_safe_manifest_entry "${old_rel}"; then
                echo "Warning: Skipping untrusted .rikka-manifest entry: ${old_rel}" >&2
                continue
            fi

            keep="false"
            for cur_rel in "${new_manifest[@]}"; do
                if [[ "${cur_rel}" == "${old_rel}" ]]; then
                    keep="true"
                    break
                fi
            done

            if [[ "${keep}" == "false" && -n "${real_agent_root}" ]]; then
                stale_path="${real_agent_root}/${old_rel}"
                assert_no_symlink_chain "${TARGET_ROOT}" "${stale_path}"
                stale_parent="$(dirname "${stale_path}")"
                if [[ -d "${stale_parent}" && -f "${stale_path}" && ! -L "${stale_path}" ]]; then
                    real_stale_parent="$(cd "${stale_parent}" && pwd -P)"
                    case "${real_stale_parent}/" in
                        "${real_agent_root}/"*)
                            if [[ "${DRY_RUN}" == "true" ]]; then
                                echo "[DRY-RUN] remove stale ${stale_path#${TARGET_ROOT}/}"
                            else
                                rm -f "${stale_path}"
                            fi
                            ;;
                        *)
                            echo "Warning: Refusing out-of-root stale path: ${stale_path}" >&2
                            ;;
                    esac
                fi
            fi
        done < "${manifest_file}"
    fi

    if [[ "${DRY_RUN}" == "false" ]]; then
        assert_no_symlink_chain "${TARGET_ROOT}" "${manifest_file}"
        mkdir -p "$(dirname "${manifest_file}")"
        printf "%s\n" "${new_manifest[@]}" > "${manifest_file}"
        echo "[OK] Synced 6-layer ${NAMESPACE} + schemas/standards (${#new_manifest[@]} files) -> ${root_path}/*/${NAMESPACE}/"
    else
        echo "[DRY-RUN] Would sync ${#new_manifest[@]} files (6 layers + schemas/standards) into ${root_path}/*/${NAMESPACE}/"
    fi

    unset new_manifest
done

if [[ "${DRY_RUN}" == "true" ]]; then
    echo "Dry-run complete. No files were modified."
else
    echo "Done. All 6 cognitive layers, schemas, and standards of ${NAMESPACE} are up to date."
fi
