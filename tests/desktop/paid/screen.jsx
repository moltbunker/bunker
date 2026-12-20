
import { createRoot } from "react-dom/client";
import "@bunker/ui/theme.css";
import "@bunker/ui/style.css";
import { WalletPage } from "../../../apps/desktop/src/v2/wallet";

const view = { connection: await window.bunker.getStatus(), bridge: window.bunker };
createRoot(document.querySelector("#root")).render(<WalletPage view={view} screen="wallet" go={() => {}} />);
