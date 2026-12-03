import Foundation
import HandsalCore
import Testing

@testable import HandsalFileKey

/// The backend owns which keys it makes. Only a key that says what it is can exist.
@Suite("throwaway marker label")
struct MarkerLabelTests {
    @Test func aLabelWithoutTheMarkerIsRefused() throws {
        for label in ["laptop", "throwaway key", "Throwaway software key", " throwaway software key", "my throwaway software key"] {
            let rig = FileRig()
            let out = rig.keygen(label: label)
            #expect(out.exit == 2 && lineText(out) == errorLine("schema_refused"), Comment(rawValue: label))
            #expect(!rig.exists(rig.home), "nothing on disk for \(label)")
            #expect(rig.display.shown.isEmpty)
        }
    }

    @Test func theMarkerLabelIsAccepted() throws {
        for label in [FileKeyBackend.markerLabel, FileKeyBackend.markerLabel + " alice", FileKeyBackend.markerLabel + ": tmp-acme 2026"] {
            let rig = FileRig()
            #expect(rig.keygen(label: label).exit == 0, Comment(rawValue: label))
        }
        #expect(FileKeyBackend.markerLabel == "throwaway software key")
    }

    @Test func theMarkerSurvivesInTheKeyRecord() throws {
        let rig = FileRig()
        let label = FileKeyBackend.markerLabel + " bob"
        #expect(rig.keygen(person: "bob", label: label).exit == 0)
        #expect(try rig.stored().label == label)
    }
}
