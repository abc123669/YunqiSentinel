import org.gradle.api.file.DuplicatesStrategy
import org.gradle.language.jvm.tasks.ProcessResources

plugins {
    alias(libs.plugins.shadow)
}

dependencies {
    implementation(project(":sentinel-api"))
    implementation(project(":sentinel-crypto"))
    implementation(project(":sentinel-ipdb"))
    implementation(project(":sentinel-risk"))
    implementation(libs.javalin)
    implementation(libs.sqlite.jdbc)
    implementation(libs.postgresql)
    implementation(libs.hikaricp)
    implementation(libs.slf4j.simple)

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.named<ProcessResources>("processResources") {
    val webuiDist = rootProject.file("webui/dist")
    if (webuiDist.isDirectory) {
        from(webuiDist) {
            into("webui")
            duplicatesStrategy = DuplicatesStrategy.EXCLUDE
        }
    }
}

tasks.shadowJar {
    archiveBaseName.set("YunqiSentinel-Hub")
    archiveClassifier.set("")
    mergeServiceFiles()
    manifest {
        attributes("Main-Class" to "cn.yunqimc.sentinel.hub.SentinelHubMain")
    }
}
