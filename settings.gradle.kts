pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

rootProject.name = "YunqiSentinel"

include(
    "sentinel-api",
    "sentinel-crypto",
    "sentinel-ipdb",
    "sentinel-forensics",
    "sentinel-risk",
    "sentinel-client",
    "sentinel-hub",
    "sentinel-paper",
    "sentinel-velocity"
)
