/*

   nsjail - isolating the binary
   -----------------------------------------

   Copyright 2014 Google Inc. All Rights Reserved.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

     http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.

*/

#ifndef NS_CONTAIN_H
#define NS_CONTAIN_H

#include <stdbool.h>
#include <sys/types.h>

#include "nsjail.h"

namespace contain {

bool setupFD(nsj_t* nsj, int fd_in, int fd_out, int fd_err);
bool setupParentDeathSignal(int parent_fd, pid_t expected_parent);
bool containProc(nsj_t* nsj, int parent_fd, pid_t* expected_parent);

}  // namespace contain

#endif /* NS_CONTAIN_H */
