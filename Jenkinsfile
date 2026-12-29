// OmniCheck SecurityCheck - Declarative Jenkins Pipeline
// Zamanlama: Her gün saat 09:00 (0 9 * * *)
pipeline {
    agent any

    triggers {
        cron('0 9 * * *')
    }

    parameters {
        booleanParam(name: 'RUN_WAF_GATE', defaultValue: true, description: 'Coklu WAF Bypass & False Positive Guvenlik Kapisini calistir')
        booleanParam(name: 'WAF_ONLY', defaultValue: false, description: 'Yalnizca WAF testini calistir (SQL/PC taramasini atla)')
        string(name: 'WAF_TARGETS', defaultValue: 'http://localhost:8091,http://localhost:8092,http://localhost:8093', description: 'Virgulle ayrilmis WAF hedef URL listesi')
        booleanParam(name: 'FAIL_ON_WAF_BYPASS', defaultValue: true, description: 'WAF Bypass yakalandiginda build basarisiz olsun (exit code 1)')
        booleanParam(name: 'FAIL_ON_FALSE_POSITIVE', defaultValue: true, description: 'WAF False Positive yakalandiginda build basarisiz olsun (exit code 1)')
        booleanParam(name: 'RUN_NETCHECK_GATE', defaultValue: true, description: 'NetCheck Ag Saldiri Yuzeyi & Drift Guvenlik Kapisini calistir')
        string(name: 'NETCHECK_TARGET', defaultValue: '127.0.0.1', description: 'NetCheck RFC 1918 / Local hedef IP veya CIDR')
        booleanParam(name: 'FAIL_ON_NETCHECK_DRIFT', defaultValue: true, description: 'NetCheck yeni port/Rogue Host/ARP Spoofing drift bulursa build basarisiz olsun')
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
                    if ("--send-email") {
                        wafArgs += " --send-email"
                    }
                    bat "venv\\Scripts\\python.exe SecurityCheck\\cli.py --config-file SecurityCheck\\automation_config.json ${wafArgs}"
                }
            }
        }

        stage('NetCheck Network & Drift Gate') {
            when {
                expression { return params.RUN_NETCHECK_GATE }
            }
            steps {
                script {
                    def netArgs = "--target \"${params.NETCHECK_TARGET}\""
                    if (params.FAIL_ON_NETCHECK_DRIFT) {
                        netArgs += " --fail-on-drift"
                    }
                    bat "venv\\Scripts\\python.exe NetCheck\\cli.py ${netArgs}"
                }
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'SecurityCheck/output/SQL_Security_Check_Raporu.html, SecurityCheck/output/security_summary.json, SecurityCheck/output/*security_junit.xml, NetCheck/output/NetCheck_Guvenlik_Raporu.html, NetCheck/output/netcheck_summary.json, NetCheck/output/netcheck_junit.xml', allowEmptyArchive: true
            junit allowEmptyResults: true, testResults: 'SecurityCheck/output/*security_junit.xml, NetCheck/output/netcheck_junit.xml'
        }
    }
}
