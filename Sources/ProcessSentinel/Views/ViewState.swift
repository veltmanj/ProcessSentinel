import SwiftUI

/// Alias for SwiftUI's `State` property wrapper.
///
/// Recent SDKs implement `@State` as a macro whose compiler plugin ships only with Xcode, so
/// `@State` fails to build with the Command Line Tools alone. Referring to the property-wrapper
/// type through an alias bypasses the macro and behaves identically.
typealias ViewState = SwiftUI.State
