plugins {
    alias(libs.plugins.shadow)
}

dependencies {
    compileOnly(libs.paper.api)
    implementation(project(":sentinel-api"))
    implementation(project(":sentinel-crypto"))
    implementation(project(":sentinel-ipdb"))
    implementation(project(":sentinel-forensics"))
    implementation(project(":sentinel-risk"))
    implementation(project(":sentinel-client"))

    testImplementation(libs.paper.api)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.shadowJar {
    archiveBaseName.set("YunqiSentinel-Paper")
    archiveClassifier.set("")
    mergeServiceFiles()
    // Keep SQLite & zstd-jni native libs un-relocated because JNI native lookup depends on exact package names
    // Relocate pure-Java libs only if not provided by Paper (Paper provides Gson & SLF4J)
    dependencies {
        exclude(dependency("org.slf4j:.*"))
        exclude(dependency("com.google.code.gson:.*"))
    }
}
