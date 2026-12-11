// OmniCheck SecurityCheck - Declarative Jenkins Pipeline
// Zamanlama: Her gün saat 16:51 (51 16 * * *)
pipeline {
    agent any

    triggers {
        cron('51 16 * * *')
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
                        venv\Scripts\pip.exe install -r requirements.txt
                    )
                '''
            }
        }

        stage('OmniCheck Security Scan') {
            steps {
                bat '''
                    venv\Scripts\python.exe SecurityCheck\cli.py --config-file SecurityCheck\automation_config.json --send-email  
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'SecurityCheck/output/SQL_Security_Check_Raporu.html, SecurityCheck/output/security_summary.json, SecurityCheck/output/security_junit.xml', allowEmptyArchive: true
            junit allowEmptyResults: true, testResults: 'SecurityCheck/output/security_junit.xml'
        }
    }
}
