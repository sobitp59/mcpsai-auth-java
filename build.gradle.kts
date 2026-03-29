plugins {
    `java-library`
    `maven-publish`
    signing
    id("com.gradleup.nmcp") version "0.1.3"
}

allprojects {
    group = property("group") as String
    version = property("version") as String

    repositories {
        mavenCentral()
    }
}

// Aggregate publishing: bundles all subproject artifacts and uploads to Maven Central Portal
nmcp {
    publishAllProjectsProbablyBreakingProjectIsolation {
        username = findProperty("centralPortalUsername") as String? ?: ""
        password = findProperty("centralPortalPassword") as String? ?: ""
        // AUTOMATIC: released immediately after validation
        // USER_MANAGED: appears in portal UI for manual review before release
        publicationType = "AUTOMATIC"
    }
}

subprojects {
    if (name == "mcpsai-auth-bom") return@subprojects

    apply(plugin = "java-library")
    apply(plugin = "maven-publish")
    apply(plugin = "signing")

    java {
        toolchain {
            languageVersion.set(JavaLanguageVersion.of(property("javaVersion") as String))
        }
        withSourcesJar()
        withJavadocJar()
    }

    tasks.withType<Test> {
        useJUnitPlatform()
    }

    tasks.withType<Javadoc> {
        (options as StandardJavadocDocletOptions).apply {
            addStringOption("Xdoclint:none", "-quiet")
            encoding = "UTF-8"
        }
    }

    publishing {
        publications {
            create<MavenPublication>("mavenJava") {
                from(components["java"])
                pom {
                    name.set(project.name)
                    description.set("MCP Hub Auth SDK for Java - ${project.name}")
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
                name = "LocalStaging"
                url = uri(layout.buildDirectory.dir("staging-deploy"))
            }
        }
    }

    signing {
        val signingKey = findProperty("signingKey") as String?
        val signingPassword = findProperty("signingPassword") as String?
        if (signingKey != null && signingPassword != null) {
            useInMemoryPgpKeys(signingKey, signingPassword)
            sign(publishing.publications["mavenJava"])
        }
    }
}
