dependencies {
    api(project(":sentinel-api"))
    api(project(":sentinel-crypto"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}
