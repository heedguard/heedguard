import Foundation
import Testing
@testable import HeedGuardKit

private func denied(_ list: [[String: String]]) throws -> [String]? {
    PermissionNote.denied(try variant { $0["not_verifiable"] = list }, home: "/Users/a")
}

private func folder(_ path: String, machine: String = "local", reason: String = "not_permitted") -> [String: String] {
    ["machine": machine, "check": "folder", "reason": reason, "detail": path]
}

@Test func onlyTheProtectedFoldersOfHomeAreNoted() throws {
    #expect(try denied([folder("/Users/a/Downloads"), folder("/Users/a/Desktop")]) == ["Desktop", "Downloads"])
    #expect(try denied([
        folder("/Users/a/Documents/work"), folder("/Users/a/code"), folder("/Volumes/x/Documents"),
        folder("/Users/a/Documents", machine: "web-01"), folder("/Users/a/Documents", reason: "cloud_only"),
    ]) == [])
    #expect(PermissionNote.denied(nil) == nil)
}

@Test func oneNoteAtATimeInOrder() {
    func note(_ background: String?, _ folders: [String], _ off: Bool, _ silenced: Set<String> = []) -> PermissionNote? {
        PermissionNote.current(background: background, folders: folders, notificationsDenied: off, silenced: silenced)
    }
    #expect(note("why", ["Desktop"], true) == .background("why"))
    #expect(note(nil, ["Desktop"], true) == .folders(["Desktop"]))
    #expect(note(nil, [], true) == .notifications)
    #expect(note(nil, [], false) == nil)
    // Silenced ones leave their place to the next.
    let folders = PermissionNote.folders(["Desktop"]), off = PermissionNote.notifications
    #expect(note(nil, ["Desktop"], true, Set(folders.ids)) == .notifications)
    #expect(note(nil, ["Desktop", "Documents"], true, Set(folders.ids)) == .folders(["Documents"]))
    #expect(note(nil, ["Desktop"], true, Set(folders.ids + off.ids)) == nil)
    // The background task's cannot be silenced.
    #expect(PermissionNote.background("why").ids.isEmpty)
}

@Test func aPermissionLostAgainIsNotedAgain() {
    let all = Set(PermissionNote.folders(["Desktop", "Documents"]).ids + PermissionNote.notifications.ids)
    #expect(PermissionNote.standing(all, folders: ["Desktop", "Documents"], notificationsDenied: true) == all)
    #expect(PermissionNote.standing(all, folders: ["Desktop"], notificationsDenied: true)
        == Set(PermissionNote.folders(["Desktop"]).ids + PermissionNote.notifications.ids))
    #expect(PermissionNote.standing(all, folders: [], notificationsDenied: false).isEmpty)
    // Not known yet: nothing changes.
    #expect(PermissionNote.standing(all, folders: nil, notificationsDenied: nil) == all)
}

@Test func aNoteSaysWhatIsLostAndOpensItsSettings() {
    #expect(es.permission(.folders(["Documents"])) == ("macOS no deja leer Documentos", "Lo que haya ahí no se vigila.", "Abrir Archivos y carpetas"))
    #expect(es.permission(.folders(["Desktop", "Documents", "Downloads"])).title == "macOS no deja leer Escritorio, Documentos y Descargas")
    #expect(en.permission(.folders(["Desktop", "Downloads"])).title == "macOS does not let HeedGuard read Desktop and Downloads")
    #expect(es.permission(.notifications) == ("Notificaciones desactivadas", "Un urgente solo se verá en el icono.", "Abrir Notificaciones"))
    #expect(es.permission(.background("why")) == ("Tarea en segundo plano desactivada", "why", "Abrir Ítems de inicio"))
    #expect(PermissionNote.folders(["Desktop"]).settings(bundleID: nil)?.query == "Privacy_FilesAndFolders")
    #expect(PermissionNote.notifications.settings(bundleID: "dev.example")?.query == "id=dev.example")
}
