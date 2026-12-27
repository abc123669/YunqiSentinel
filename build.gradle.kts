import org.gradle.api.plugins.JavaPluginExtension
import org.gradle.api.tasks.compile.JavaCompile
import org.gradle.api.tasks.testing.Test
import org.gradle.jvm.toolchain.JavaLanguageVersion

plugins {
    base
}

allprojects {
    group = property("sentinelGroup").toString()
    version = property("sentinelVersion").toString()

    repositories {
        mavenCentral()
        maven("https://repo.papermc.io/repository/maven-public/")
    }
}

subprojects {
    apply(plugin = "java-library")

    extensions.configure<JavaPluginExtension> {
        toolchain {
            languageVersion.set(JavaLanguageVersion.of(21))
        }
        withSourcesJar()
    }

    tasks.withType<JavaCompile>().configureEach {
        options.encoding = "UTF-8"
        options.release.set(21)
        options.compilerArgs.addAll(listOf("-Xlint:deprecation", "-parameters"))
    }

    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
        testLogging {
            events("passed", "skipped", "failed")
        }
    }
}

tasks.register("packageRelease") {
    group = "distribution"
    description = "Build all distributable single-JAR artifacts into dist/"
    dependsOn(
        ":sentinel-paper:shadowJar",
        ":sentinel-hub:shadowJar",
        ":sentinel-velocity:shadowJar"
    )
    doLast {
        val distDir = layout.projectDirectory.dir("dist").asFile
        distDir.mkdirs()
        val ver = project.version.toString()
        copy {
            from(project(":sentinel-paper").layout.buildDirectory.dir("libs")) {
                include("YunqiSentinel-Paper-${ver}.jar")
            }
            from(project(":sentinel-hub").layout.buildDirectory.dir("libs")) {
                include("YunqiSentinel-Hub-${ver}.jar")
            }
            from(project(":sentinel-velocity").layout.buildDirectory.dir("libs")) {
                include("YunqiSentinel-Velocity-${ver}.jar")
            }
            into(distDir)
        }
        println("Staged release artifacts for v${ver} into ${distDir.absolutePath}")
    }
}
