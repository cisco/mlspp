#pragma once

#include "mls/core_types.h"
#include <namespace.h>

namespace MLS_NAMESPACE {

void
grease(Capabilities& capabilities, const ExtensionList& extensions);

void
grease(ExtensionList& extensions);

void
grease(ExtensionList& extensions, const Capabilities& capabilities);

} // namespace MLS_NAMESPACE
