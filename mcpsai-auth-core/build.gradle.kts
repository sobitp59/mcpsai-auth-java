plugins {
    `java-library`
}

dependencies {
    api(libs.nimbus.jose.jwt)
    api(libs.slf4j.api)

    testImplementation(project(":mcpsai-auth-test"))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.assertj.core)
    testImplementation(libs.mockito.core)
    testRuntimeOnly(libs.logback.classic)
}
