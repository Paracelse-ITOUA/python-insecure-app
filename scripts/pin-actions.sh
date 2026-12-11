#!/usr/bin/env bash

set -euo pipefail

pin_action() {
    local action="$1"
    local tag="$2"
    local repo
    local sha

    # Extract owner/repository
    repo=$(echo "$action" | cut -d/ -f1,2)

    # Resolve tag to commit SHA
    sha=$(gh api "repos/$repo/commits/$tag" --jq '.sha')

    # Validate SHA
    if [[ ! "$sha" =~ ^[a-f0-9]{40}$ ]]; then
        echo "ERROR: Invalid SHA for $action@$tag" >&2
        return 1
    fi

    echo "$action@$tag -> $sha"

    # Replace references in workflows
    for file in .github/workflows/*.yml; do
        sed -i -E \
            "s|(uses: ${action}@)${tag//./\\.}[[:space:]]*$|\1${sha} # ${tag}|" \
            "$file"
    done
}

pin_action actions/checkout v4
pin_action actions/checkout v5
pin_action actions/upload-artifact v4
pin_action github/codeql-action/upload-sarif v3
pin_action github/codeql-action/upload-sarif v4
pin_action trufflesecurity/trufflehog v3.100.1
