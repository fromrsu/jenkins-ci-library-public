def call(Map args) {
    String action = args.action ?: 'validate'
    if (!['validate', 'synthetic', 'release-gate'].contains(action)) {
        error("Unsupported CI quality action: ${action}")
    }
    String python = args.python ?: 'python3'
    String tool = '.ci-quality/quality_gate.py'
    writeFile file: tool, text: libraryResource('ci/quality/quality_gate.py')
    String command
    String output = args.output ?: 'reports/ci/quality-synthetic'
    boolean windows = (args.shell ?: 'sh') == 'powershell'
    if (action == 'synthetic') {
        command = "${quote(python, windows)} ${quote(tool, windows)} synthetic --output ${quote(output, windows)}"
    } else {
        String document = args.document ?: error("CI quality ${action} requires document")
        command = "${quote(python, windows)} ${quote(tool, windows)} ${action} ${quote(document, windows)}"
    }
    if (windows) {
        powershell script: "& ${command}"
    } else {
        sh script: command
    }
    if (action == 'synthetic') {
        archiveArtifacts artifacts: "${output}/**", allowEmptyArchive: false, fingerprint: true
    }
}

String quote(String value, boolean windows) {
    return windows ? "'${value.replace("'", "''")}'" : "'${value.replace("'", "'\"'\"'")}'"
}
