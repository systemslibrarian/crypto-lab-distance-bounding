import "./style.css";
import { mount } from "./ui/app";
import { mountDistanceBoundingChallenge } from "./student-challenge";

const root = document.querySelector<HTMLElement>("#main");
if (!root) throw new Error("missing #main");
mount(root);

// The Challenge stands after the lab's own sections. They redraw only their result, never this.
const challenge = document.createElement("section");
challenge.id = "challenge";
root.append(challenge);
mountDistanceBoundingChallenge(challenge);
