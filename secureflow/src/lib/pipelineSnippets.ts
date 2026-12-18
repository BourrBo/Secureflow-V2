export function createPipelineSnippets(apiBase: string) {
  const gateUrl = `${apiBase}/api/gate/evaluate`;
  const blockedCheck =
    `test "$(echo "$RESP" | jq -r 'if has("blocked") then (.blocked != false) else (.passed != true) end')" = "false" || exit 1`;

  return {
    github: `- name: SecureFlow gate
  run: |
    BODY=$(jq -n \\
      --arg project_id "<project-id>" \\
      --arg commit_sha "$GITHUB_SHA" \\
      --argjson dry_run "\${SECUREFLOW_DRY_RUN:-false}" \\
      '{project_id:$project_id,fail_on:"critical,high",commit_sha:$commit_sha,triggered_by:"github-actions",pipeline:"github-actions",dry_run:$dry_run}')
    RESP=$(curl -sS -X POST "${gateUrl}" \\
      -H "X-API-Key: $SECUREFLOW_API_KEY" \\
      -H "Content-Type: application/json" \\
      -d "$BODY")
    echo "$RESP" | jq .
    ${blockedCheck}
  env:
    SECUREFLOW_API_KEY: \${{ secrets.SECUREFLOW_API_KEY }}
    SECUREFLOW_DRY_RUN: "false"`,

    jenkins: `stage('SecureFlow gate') {
  steps {
    withCredentials([string(credentialsId: 'secureflow-api-key', variable: 'SECUREFLOW_API_KEY')]) {
      sh '''
        BODY=$(jq -n \\
          --arg project_id "<project-id>" \\
          --arg commit_sha "$GIT_COMMIT" \\
          --argjson dry_run "\${SECUREFLOW_DRY_RUN:-false}" \\
          '{project_id:$project_id,fail_on:"critical,high",commit_sha:$commit_sha,triggered_by:"jenkins",pipeline:"jenkins",dry_run:$dry_run}')
        RESP=$(curl -sS -X POST "${gateUrl}" \\
          -H "X-API-Key: $SECUREFLOW_API_KEY" \\
          -H "Content-Type: application/json" \\
          -d "$BODY")
        echo "$RESP" | jq .
        ${blockedCheck}
      '''
    }
  }
}`,

    gitlab: `secureflow_gate:
  stage: test
  image: alpine:3.22.3@sha256:55ae5d250caebc548793f321534bc6a8ef1d116f334f18f4ada1b2daad3251b2
  variables:
    SECUREFLOW_DRY_RUN: "false"
  before_script:
    - apk add --no-cache curl jq
  script:
    - |
      BODY=$(jq -n \\
        --arg project_id "<project-id>" \\
        --arg commit_sha "$CI_COMMIT_SHA" \\
        --argjson dry_run "\${SECUREFLOW_DRY_RUN:-false}" \\
        '{project_id:$project_id,fail_on:"critical,high",commit_sha:$commit_sha,triggered_by:"gitlab-ci",pipeline:"gitlab-ci",dry_run:$dry_run}')
      RESP=$(curl -sS -X POST "${gateUrl}" \\
        -H "X-API-Key: $SECUREFLOW_API_KEY" \\
        -H "Content-Type: application/json" \\
        -d "$BODY")
      echo "$RESP" | jq .
      ${blockedCheck}`,
  };
}
