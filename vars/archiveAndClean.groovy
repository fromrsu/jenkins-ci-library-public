import groovy.json.JsonSlurper

def call(Map args = [:]) {
    String artifacts = args.artifacts ?: 'reports/ci/**'
    String summaryFile = args.summaryFile
    String expectedStatus = args.expectedStatus ?: 'PASS'
    boolean allowEmpty = args.allowEmptyArchive == null ? true : args.allowEmptyArchive
    try {
        archiveArtifacts artifacts: artifacts, allowEmptyArchive: allowEmpty, fingerprint: true
        if (summaryFile) {
            if (!fileExists(summaryFile)) {
                error "Required CI summary is missing: ${summaryFile}"
            }
            def summary = new JsonSlurper().parseText(readFile(summaryFile))
            if (summary.status != expectedStatus) {
                error "CI summary status is ${summary.status}, expected ${expectedStatus}"
            }
        }
    } finally {
        cleanWs()
    }
}
