import groovy.json.JsonOutput
import groovy.json.JsonSlurper

@NonCPS
def toSerializable(Object value) {
    if (value instanceof Map) {
        return value.collectEntries { key, item -> [(key): toSerializable(item)] }
    }
    if (value instanceof List) {
        return value.collect { toSerializable(it) }
    }
    return value
}

@NonCPS
def parseConfig(String text) {
    toSerializable(new JsonSlurper().parseText(text))
}

@NonCPS
def summaryJson(Object value) {
    JsonOutput.prettyPrint(JsonOutput.toJson(value))
}

@NonCPS
def shellQuote(String value) {
    "'" + value.replace("'", "'\"'\"'") + "'"
}

@NonCPS
def powerShellQuote(String value) {
    "'" + value.replace("'", "''") + "'"
}

def call(Map args) {
    if (args.environment) {
        withEnv(args.environment.collect { key, value -> "${key}=${value}" }) {
            return runPipeline(args)
        }
        return
    }
    return runPipeline(args)
}

def runPipeline(Map args) {
    String agentLabel = args.agentLabel ?: 'pilot-linux'
    String profile = args.profile ?: 'quick'
    String configFile = args.configFile ?: 'ci/ci.config.json'
    String commitSha = args.commitSha ?: ''
    String rulesRevision = args.rulesRevision ?: ''
    String requestId = args.requestId ?: ''
    String revisionCommand = args.revisionCommand ?: ''
    boolean requireCommit = args.requireCommit == null ? true : args.requireCommit
    int timeoutMinutes = args.timeoutMinutes ?: 120
    String summaryFile = args.summaryFile ?: 'reports/ci/summary.json'
    if (!requireCommit && (commitSha || rulesRevision || revisionCommand)) {
        error('requireCommit: false cannot be combined with unverified revision fields')
    }
    if (requireCommit || commitSha) {
        if (!(commitSha ==~ /[0-9a-fA-F]{40}/)) {
            error('commitSha must be an exact 40-character hexadecimal commit')
        }
    }
    if (rulesRevision && !(rulesRevision ==~ /[0-9a-fA-F]{64}/)) {
        error('rulesRevision must be a 64-character hexadecimal SHA-256')
    }
    if (requireCommit && (!!rulesRevision != !!revisionCommand)) {
        error('rulesRevision and revisionCommand must be provided together')
    }
    if (args.requestIdRegex && !(requestId ==~ args.requestIdRegex)) {
        error('requestId does not match the required identity format')
    }
    properties([disableConcurrentBuilds()])
    def summary = null
    timestamps {
    node(agentLabel) {
        timeout(time: timeoutMinutes, unit: 'MINUTES') {
            boolean primaryFailure = false
            try {
                if (requireCommit) {
                    stage('Checkout exact commit') {
                        if (args.scmUrl) {
                            checkout([
                                $class: 'GitSCM',
                                branches: [[name: args.branchSpec ?: 'main']],
                                doGenerateSubmoduleConfigurations: false,
                                extensions: [],
                                submoduleCfg: [],
                                userRemoteConfigs: [[
                                    url: args.scmUrl,
                                    credentialsId: args.credentialsId ?: '',
                                    refspec: args.refspec ?: '+refs/heads/*:refs/remotes/origin/*'
                                ]]
                            ])
                        } else {
                            checkout scm
                        }
                        String refspec = args.refspec ?: '+refs/heads/*:refs/remotes/origin/*'
                        withNetworkRetry {
                            sh "git fetch --force --tags origin ${shellQuote(refspec)}"
                        }
                        sh "git checkout --force ${commitSha}"
                        sh 'git clean -ffdx'
                        if (revisionCommand) {
                            String output = sh(script: revisionCommand, returnStdout: true).trim()
                            def match = output =~ /"rulesRevision"\s*:\s*"([0-9a-fA-F]{64})"/
                            if (!match.find() || match.group(1).toLowerCase() != rulesRevision.toLowerCase()) {
                                error('rulesRevision does not match the candidate commit')
                            }
                        }
                    }
                }
                def config = args.config
                if (!config && args.configJson) {
                    config = parseConfig(args.configJson)
                }
                if (!config) {
                    if (!fileExists(configFile)) {
                        error("CI config is missing: ${configFile}")
                    }
                    config = parseConfig(readFile(configFile))
                }
                if (config.schema_version != 'ci-config-v1' && config.schema_version != 'kmg-ci-config-v1') {
                    error('Unsupported CI config schema')
                }
                def profileConfig = config.profiles[profile]
                if (!profileConfig) {
                    error("Unknown CI profile: ${profile}")
                }
                writeFile file: 'reports/ci/.keep', text: ''
                def results = []
                def resultsById = [:]
                def allStages = (args.preStages ?: []) + profileConfig.stages
                if (!allStages) {
                    error('CI profile must contain at least one stage')
                }
                def stageIds = []
                allStages.each { item ->
                    String stageId = item.id ?: ''
                    if (!(stageId ==~ /[A-Za-z0-9_.-]+/) || stageIds.contains(stageId)) {
                        error('CI stage ids must be unique and contain only letters, digits, dot, underscore or dash')
                    }
                    if (!(item.command instanceof CharSequence) && !(item.command instanceof List) || !item.command) {
                        error("CI stage ${stageId} requires a command")
                    }
                    if (!(item.timeout_ms instanceof Number) || item.timeout_ms.longValue() <= 0) {
                        error("CI stage ${stageId} requires a positive timeout_ms")
                    }
                    stageIds << stageId
                }
                allStages.each { item ->
                    String stageId = item.id
                    def failedDependency = (item.depends_on ?: []).find { resultsById[it]?.status != 'PASS' }
                    if (failedDependency) {
                        def skipped = [id: stageId, status: 'SKIPPED', exit_code: null, duration_ms: 0L,
                                       reason: "dependency_not_passed:${failedDependency}"]
                        results << skipped
                        resultsById[stageId] = skipped
                        return
                    }
                    stage(stageId) {
                        long started = System.currentTimeMillis()
                        int exitCode = 0
                        String reason = null
                        Exception propagatedFailure = null
                        try {
                            long stageTimeoutSeconds = Math.max(1L, (item.timeout_ms.longValue() + 999L).intdiv(1000L))
                            String stdout = "${env.WORKSPACE}/reports/ci/${stageId}.stdout.log"
                            String stderr = "${env.WORKSPACE}/reports/ci/${stageId}.stderr.log"
                            if ((item.shell ?: 'sh') == 'powershell') {
                                String command = item.command instanceof List
                                    ? '& ' + item.command.collect { powerShellQuote(it.toString()) }.join(' ')
                                    : item.command.toString()
                                String statusPath = "${env.WORKSPACE}/reports/ci/${stageId}.exit"
                                String script = """
\$ciStatusPath = ${powerShellQuote(statusPath)}
Remove-Item -LiteralPath \$ciStatusPath -Force -ErrorAction SilentlyContinue
\$ciJob = Start-Job -ScriptBlock {
    Set-Location -LiteralPath ${powerShellQuote(env.WORKSPACE)}
    ${command}
    \$ciCode = if (\$null -eq \$LASTEXITCODE) { 0 } else { \$LASTEXITCODE }
    Set-Content -LiteralPath ${powerShellQuote(statusPath)} -Value \$ciCode
}
if (-not (Wait-Job -Job \$ciJob -Timeout ${stageTimeoutSeconds})) {
    Receive-Job -Job \$ciJob
    Stop-Job -Job \$ciJob
    Receive-Job -Job \$ciJob
    Remove-Job -Job \$ciJob -Force
    Remove-Item -LiteralPath \$ciStatusPath -Force -ErrorAction SilentlyContinue
    exit 124
}
Receive-Job -Job \$ciJob
\$ciState = \$ciJob.State
\$ciCode = if (Test-Path -LiteralPath \$ciStatusPath) { [int](Get-Content -LiteralPath \$ciStatusPath) } else { 1 }
Remove-Job -Job \$ciJob
Remove-Item -LiteralPath \$ciStatusPath -Force -ErrorAction SilentlyContinue
if (\$ciState -ne 'Completed') { exit 1 }
exit \$ciCode
"""
                                exitCode = powershell(script: "& {\n${script}\n} > ${powerShellQuote(stdout)} 2> ${powerShellQuote(stderr)}", returnStatus: true)
                            } else {
                                String command = item.command instanceof List
                                    ? item.command.collect { shellQuote(it.toString()) }.join(' ')
                                    : item.command.toString()
                                exitCode = sh(script: "timeout --signal=TERM --kill-after=10s ${stageTimeoutSeconds}s bash -s > ${shellQuote(stdout)} 2> ${shellQuote(stderr)} <<'__CI_COMMAND__'\n${command}\n__CI_COMMAND__", returnStatus: true)
                            }
                        } catch (Exception e) {
                            exitCode = 1
                            reason = e.class.simpleName
                            if (e instanceof InterruptedException || e instanceof org.jenkinsci.plugins.workflow.steps.FlowInterruptedException) {
                                propagatedFailure = e
                            } else {
                                echo "CI stage ${stageId} raised ${e.class.name}: ${e.message}"
                            }
                        }
                        if (propagatedFailure) {
                            throw propagatedFailure
                        }
                        String status = exitCode == 0 ? 'PASS' : 'FAIL'
                        if (exitCode != 0 && reason == null) {
                            reason = exitCode == 124 || exitCode == 137 ? 'timeout_exceeded' : 'command_failed'
                        }
                        def result = [id: stageId, status: status, exit_code: exitCode,
                                      duration_ms: System.currentTimeMillis() - started,
                                      reason: status == 'PASS' ? null : reason,
                                      stdout_log: "reports/ci/${stageId}.stdout.log",
                                      stderr_log: "reports/ci/${stageId}.stderr.log"]
                        results << result
                        resultsById[stageId] = result
                    }
                }
                summary = [
                    schema_version: 'ci-report-v1',
                    request_id: requestId,
                    commit: commitSha,
                    profile: profile,
                    rules_revision: rulesRevision,
                    qualification: profileConfig.qualification,
                    status: results.every { it.status == 'PASS' } ? 'PASS' : 'FAIL',
                    stages: results
                ]
                writeFile file: summaryFile, text: summaryJson(summary)
                if (summary.status != 'PASS') {
                    error("CI profile ${profile} failed")
                }
            } catch (Throwable failure) {
                primaryFailure = true
                echo "CI failure before cleanup: ${failure.class.name}: ${failure.message}"
                throw failure
            } finally {
                try {
                    archiveAndClean(
                        artifacts: args.artifacts ?: 'reports/ci/**',
                        summaryFile: summaryFile,
                        expectedStatus: primaryFailure ? '' : 'PASS',
                        allowMissingSummary: primaryFailure,
                        allowEmptyArchive: true
                    )
                } catch (Throwable cleanupFailure) {
                    if (!primaryFailure) {
                        throw cleanupFailure
                    }
                    echo "CI cleanup also failed: ${cleanupFailure.class.name}: ${cleanupFailure.message}"
                }
            }
        }
    }
    }
    return summary
}
