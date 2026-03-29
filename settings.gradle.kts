pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

rootProject.name = "mcpsai-auth"

include("mcpsai-auth-bom")
include("mcpsai-auth-core")
include("mcpsai-auth-spring-boot-starter")
include("mcpsai-auth-test")
