import groovy.json.JsonSlurper

@NonCPS
def parseSummary(String text) {
    new JsonSlurper().parseText(text)
}

def call(Map args = [:]) {
    String artifacts = args.artifacts ?: 'reports/ci/**'
    String summaryFile = args.summaryFile
    String expectedStatus = args.expectedStatus == null ? 'PASS' : args.expectedStatus
    boolean allowEmpty = args.allowEmptyArchive == null ? true : args.allowEmptyArchive
    boolean allowMissingSummary = args.allowMissingSummary == true
    try {
        archiveArtifacts artifacts: artifacts, allowEmptyArchive: allowEmpty, fingerprint: true
        if (summaryFile) {
            if (!fileExists(summaryFile)) {
                if (!allowMissingSummary) {
                    error "Required CI summary is missing: ${summaryFile}"
                }
            } else {
                def summary = parseSummary(readFile(summaryFile))
                if (expectedStatus && summary.status != expectedStatus) {
                    error "CI summary status is ${summary.status}, expected ${expectedStatus}"
                }
            }
        }
    } finally {
        cleanWs()
    }
}
