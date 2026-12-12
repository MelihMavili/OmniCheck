// OmniCheck SecurityCheck - Declarative Jenkins Pipeline
// Zamanlama: Her gün saat 16:51 (51 16 * * *)
pipeline {
    agent any

    triggers {
        cron('51 16 * * *')
    }

    parameters {
        booleanParam(name: 'RUN_WAF_GATE', defaultValue: true, description: 'Coklu WAF Bypass & False Positive Guvenlik Kapisini calistir')
        booleanParam(name: 'WAF_ONLY', defaultValue: false, description: 'Yalnizca WAF testini calistir (SQL/PC taramasini atla)')
        string(name: 'WAF_TARGETS', defaultValue: 'http://localhost:8091,http://localhost:8092', description: 'Virgulle ayrilmis WAF hedef URL listesi')
        booleanParam(name: 'FAIL_ON_WAF_BYPASS', defaultValue: true, description: 'WAF Bypass yakalandiginda build basarisiz olsun (exit code 1)')
        booleanParam(name: 'FAIL_ON_FALSE_POSITIVE', defaultValue: true, description: 'WAF False Positive yakalandiginda build basarisiz olsun (exit code 1)')
    }

    options {
        timestamps()
        buildDiscarder(logRotator(numToKeepStr: '15'))
    }

    stages {
        stage('Ortam Kontrolu') {
            steps {
                bat '''
                    if not exist venv (
                        python -m venv venv
                        venv\\Scripts\\pip.exe install -r requirements.txt
                    )
                '''
            }
        }

        stage('OmniCheck Security Scan') {
            when {
                expression { return !params.WAF_ONLY }
            }
            steps {
                script {
                    def skipWaf = params.RUN_WAF_GATE ? " --skip-waf" : ""
                    bat "venv\\Scripts\\python.exe SecurityCheck\\cli.py --config-file SecurityCheck\\automation_config.json --send-email${skipWaf}"
                    if (params.RUN_WAF_GATE) {
                        bat 'if exist SecurityCheck\\output\\security_junit.xml copy /Y SecurityCheck\\output\\security_junit.xml SecurityCheck\\output\\host_security_junit.xml'
                    }
                }
            }
        }

        stage('WAF Security & Bypass Gate') {
            when {
                expression { return params.RUN_WAF_GATE || params.WAF_ONLY }
            }
            steps {
                script {
                    def wafArgs = "--waf-only --waf-targets \"${params.WAF_TARGETS}\""
                    if (params.FAIL_ON_WAF_BYPASS) {
                        wafArgs += " --fail-on-waf-bypass"
                    }
                    if (params.FAIL_ON_FALSE_POSITIVE) {
                        wafArgs += " --fail-on-false-positive"
                    }
                    bat "venv\\Scripts\\python.exe SecurityCheck\\cli.py --config-file SecurityCheck\\automation_config.json ${wafArgs} --send-email"
                }
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'SecurityCheck/output/SQL_Security_Check_Raporu.html, SecurityCheck/output/security_summary.json, SecurityCheck/output/*security_junit.xml', allowEmptyArchive: true
            junit allowEmptyResults: true, testResults: 'SecurityCheck/output/*security_junit.xml'
        }
    }
}
