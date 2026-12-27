plugins {
    alias(libs.plugins.shadow)
}

dependencies {
    compileOnly(libs.velocity.api)
    annotationProcessor(libs.velocity.api)
    implementation(project(":sentinel-api"))
    implementation(project(":sentinel-crypto"))
    implementation(project(":sentinel-ipdb"))
    implementation(project(":sentinel-risk"))
    implementation(project(":sentinel-client"))

    testImplementation(libs.velocity.api)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.shadowJar {
    archiveBaseName.set("YunqiSentinel-Velocity")
    archiveClassifier.set("")
    mergeServiceFiles()
    dependencies {
        exclude(dependency("org.slf4j:.*"))
        exclude(dependency("com.google.code.gson:.*"))
    }
}
