plugins {
    `java-library`
}

dependencies {
    api(project(":mcpsai-auth-core"))
    implementation(libs.nimbus.jose.jwt)

    compileOnly(libs.spring.security.core)
    compileOnly(libs.spring.security.test)
    compileOnly(libs.junit.jupiter)
}
