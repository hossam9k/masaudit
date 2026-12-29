dependencyResolutionManagement {
    repositories {
        maven("http://jars.acme-libs.com/maven2")
        maven { isAllowInsecureProtocol = true; setUrl("http://old.acme-libs.com/m2") }
    }
}
