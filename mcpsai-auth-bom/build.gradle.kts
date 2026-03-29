plugins {
    `java-platform`
    `maven-publish`
    signing
}

javaPlatform {
    allowDependencies()
}

dependencies {
    constraints {
        api(project(":mcpsai-auth-core"))
        api(project(":mcpsai-auth-spring-boot-starter"))
        api(project(":mcpsai-auth-test"))
    }
}

publishing {
    publications {
        create<MavenPublication>("bom") {
            from(components["javaPlatform"])
            pom {
                name.set("mcpsai-auth-bom")
                description.set("MCP Hub Auth SDK BOM - aligns all module versions")
                url.set("https://github.com/aircwou/mcpsai-auth-java")
                licenses {
                    license {
                        name.set("Apache License 2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0")
                    }
                }
                developers {
                    developer {
                        id.set("aircwou")
                        name.set("MCP Hub Team")
                        email.set("dev@aircwou.in")
                    }
                }
                scm {
                    connection.set("scm:git:git://github.com/aircwou/mcpsai-auth-java.git")
                    developerConnection.set("scm:git:ssh://github.com/aircwou/mcpsai-auth-java.git")
                    url.set("https://github.com/aircwou/mcpsai-auth-java")
                }
            }
        }
    }
    repositories {
        maven {
            name = "OSSRH"
            url = uri("https://s01.oss.sonatype.org/service/local/staging/deploy/maven2/")
            credentials {
                username = findProperty("ossrhUsername") as String? ?: ""
                password = findProperty("ossrhPassword") as String? ?: ""
            }
        }
    }
}

signing {
    val signingKey = findProperty("signingKey") as String?
    val signingPassword = findProperty("signingPassword") as String?
    if (signingKey != null && signingPassword != null) {
        useInMemoryPgpKeys(signingKey, signingPassword)
        sign(publishing.publications["bom"])
    }
}
