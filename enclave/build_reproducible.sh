#!/usr/bin/env bash
# Build one linux/amd64 OCI archive. Publishing uses the inspected bytes.
set -euo pipefail

usage() {
    printf '%s\n' \
        'Usage: build_reproducible.sh [--context DIR] [--out OCI.tar]' \
        '                             [--tag IMAGE] [--push] [--allow-stub-core]' \
        'Requires Python 3.12+, Docker Buildx with an OCI exporter, and skopeo for --push.'
}

fail() {
    printf 'build_reproducible: %s\n' "$*" >&2
    exit 1
}

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
CONTEXT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd -P)
OUTPUT=./dist/valun-enclave.oci.tar
TAG=''
PUSH=false
STUB=false
while (( $# )); do
    case "$1" in
        --context|--out|--tag)
            [[ -n ${2:-} && $2 != --* ]] || fail "$1 requires a value"
            case "$1" in
                --context) CONTEXT=$2 ;;
                --out) OUTPUT=$2 ;;
                --tag) TAG=$2 ;;
            esac
            shift 2
            ;;
        --push) PUSH=true; shift ;;
        --allow-stub-core) STUB=true; shift ;;
        --help|-h) usage; exit 0 ;;
        *) usage >&2; fail "unknown option: $1" ;;
    esac
done

if [[ $PUSH == true ]]; then
    [[ -n $TAG ]] || fail '--push requires --tag'
    [[ $STUB == false ]] || fail 'cannot publish a build with --allow-stub-core'
    command -v skopeo >/dev/null || fail '--push requires skopeo'
fi
[[ -d $CONTEXT ]] || fail "no such context: $CONTEXT"
if [[ ! -d $CONTEXT/valun_core && $STUB == false ]]; then
    fail 'missing valun_core/. Use --context with a merged valun-core checkout or --allow-stub-core for CI only.'
fi

PYTHON=${PYTHON:-python3}
command -v "$PYTHON" >/dev/null || PYTHON=python
VERIFY=("$PYTHON" -I -B "$SCRIPT_DIR/verify_reproducible.py")
STAGE_ARGS=(--repo-root "$CONTEXT")
if [[ $STUB == true ]]; then
    STAGE_ARGS+=(--allow-stub-core)
fi

# Keep all temporary files on the output filesystem for atomic replacement.
OUT_DIR=$(dirname -- "$OUTPUT")
mkdir -p -- "$OUT_DIR"
WORK_DIR=$(mktemp -d "$OUT_DIR/.valun-build.XXXXXXXX")
cleanup() {
    rm -rf -- "$WORK_DIR"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

STAGE_DIR=$WORK_DIR/context
OUT_TAR=$WORK_DIR/build.oci.tar
"${VERIFY[@]}" "${STAGE_ARGS[@]}" stage "$STAGE_DIR"

# The option loop consumed all positional arguments. Forward only the optional tag.
if [[ -n $TAG ]]; then
    set -- --tag "$TAG"
fi
SOURCE_DATE_EPOCH=0 docker buildx build --no-cache --platform=linux/amd64 \
    --provenance=false --sbom=false --build-arg SOURCE_DATE_EPOCH=0 "$@" \
    --output "type=oci,dest=${OUT_TAR},rewrite-timestamp=true,force-compression=true" \
    -f "${STAGE_DIR}/enclave/Dockerfile.enclave" "$STAGE_DIR"

# Normalize only the outer tar headers and ordering. All OCI bytes survive intact.
DIGEST=$("${VERIFY[@]}" finalize "$OUT_TAR" "$OUTPUT")
printf 'OCI image manifest: %s\n' "$DIGEST"
if [[ $PUSH == true ]]; then
    # Extract with --no-same-owner so rootless skopeo never fails chown on uid=0 OCI entries.
    PUSH_OCI=$WORK_DIR/push-oci
    mkdir -p -- "$PUSH_OCI"
    tar --no-same-owner -xf "$OUTPUT" -C "$PUSH_OCI"
    skopeo --override-os linux --override-arch amd64 copy --preserve-digests \
        "oci:$PUSH_OCI" "docker://$TAG"
    REMOTE=$(skopeo inspect --no-tags --format '{{.Digest}}' "docker://$TAG")
    [[ $REMOTE == "$DIGEST" ]] || fail "registry digest $REMOTE differs from $DIGEST"
    printf 'Verified %s at %s\n' "$TAG" "$DIGEST"
fi
